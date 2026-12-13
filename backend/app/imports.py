# -*- coding: utf-8 -*-
"""导入管线:tshark -T ek 流式解析入 SQLite。

- 后台线程执行,批量 executemany 入库;
- 进度(已入库帧数)持续更新到 captures.frame_count;
- 完成时回填 first_ts/last_ts/protocols,状态置 ready;失败置 error。
"""
from __future__ import annotations

import json
import os
import threading
import traceback
import uuid
from datetime import datetime
from typing import List, Optional

from . import comparison_context, db, tshark_service
from .paths import UPLOAD_DIR

_INSERT = ("INSERT OR REPLACE INTO frames"
           "(capture_id,no,ts,src,dst,sport,dport,proto,length,info,stream,analysis,expert) "
           "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")

_UPDATE_META = ("UPDATE captures SET frame_count=?, first_ts=?, last_ts=?, protocols=?, status='ready', error=NULL, import_pid=NULL "
                "WHERE id=?")
_UPDATE_PROGRESS = "UPDATE captures SET frame_count=? WHERE id=?"
_UPDATE_ERROR = "UPDATE captures SET error=?, status='error', import_pid=NULL WHERE id=?"

_BATCH = 1000


def create_capture(path: str, name: Optional[str] = None) -> str:
    """登记一条 capture 记录(status=importing),返回 capture_id。"""
    p = os.path.abspath(path)
    capture_id = uuid.uuid4().hex[:12]
    db.execute(
        "INSERT INTO captures(id,name,path,size,frame_count,first_ts,last_ts,protocols,created_at,status,error) "
        "VALUES (?,?,?,?,0,NULL,NULL,?,?,'importing',NULL)",
        (capture_id, name or os.path.basename(p), p,
         _safe_size(p), json.dumps([], ensure_ascii=False),
         datetime.now().timestamp()))
    return capture_id


def _owner_alive(pid: Optional[int]) -> bool:
    """Treat unknown access as active. Never send a signal on Windows."""
    if not pid:
        return False
    if pid == os.getpid():
        return True
    if os.name != "nt":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
    if not handle:
        return ctypes.get_last_error() != 87  # ERROR_INVALID_PARAMETER (no such PID)
    try:
        return kernel.WaitForSingleObject(handle, 0) != 0
    finally:
        kernel.CloseHandle(handle)


def recover_interrupted(capture_id: Optional[str] = None) -> None:
    """Only a dead owner (or a legacy row with no owner) may be recovered."""
    query = "SELECT id,import_pid FROM captures WHERE status='importing'"
    rows = db.query(query + " AND id=?", (capture_id,)) if capture_id else db.query(query)
    for row in rows:
        if not _owner_alive(row["import_pid"]):
            db.execute("UPDATE captures SET status='error',error=?,import_pid=NULL "
                       "WHERE id=? AND status='importing' AND import_pid IS ?",
                       ("解析中断，原文件仍在时可以重试。", row["id"], row["import_pid"]))


def start_import(path: str, name: Optional[str] = None, request_id: Optional[str] = None,
                 tshark_path: Optional[str] = None) -> str:
    """创建记录并起后台线程导入。"""
    path = os.path.abspath(path)
    if request_id is None:
        request_id = uuid.uuid4().hex[:12]
    # The primary key is the durable idempotency key; concurrent callers
    # cannot claim the same import even across API worker processes.
    with db._conn() as conn:
        inserted = conn.execute(
            "INSERT OR IGNORE INTO captures(id,name,path,size,frame_count,protocols,created_at,status,import_pid) "
            "VALUES (?,?,?,?,0,?,?,'importing',?)",
            (request_id, name or os.path.basename(path), path, _safe_size(path), '[]', datetime.now().timestamp(), os.getpid()),
        ).rowcount
        row = conn.execute('SELECT path FROM captures WHERE id=?', (request_id,)).fetchone()
        if os.path.normcase(os.path.abspath(row['path'])) != os.path.normcase(path):
            raise ValueError('该请求标识已用于其他文件')
    capture_id = request_id
    if not inserted:
        return capture_id
    if tshark_path is None:
        _launch_import(capture_id, path)
    else:
        _launch_import(capture_id, path, tshark_path)
    return capture_id


def _launch_import(capture_id: str, path: str, tshark_path: Optional[str] = None) -> None:
    try:
        args = (capture_id, path) if tshark_path is None else (capture_id, path, tshark_path)
        threading.Thread(target=import_sync, args=args,
                         name=f"import-{capture_id}", daemon=True).start()
    except Exception:
        db.execute(_UPDATE_ERROR, ('无法启动解析线程，请稍后重试', capture_id))
        raise


def retry_import(capture_id: str) -> str:
    """Rebuild only a failed capture, retaining its identity and protecting reports."""
    recover_interrupted(capture_id)
    with db._conn() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT * FROM captures WHERE id=?', (capture_id,)).fetchone()
        if row is None:
            raise KeyError(capture_id)
        if row['status'] in ('ready', 'importing'):
            return capture_id
        if row['status'] != 'error':
            raise ValueError('当前状态不允许重试')
        if conn.execute('SELECT 1 FROM reports WHERE capture_id=? LIMIT 1', (capture_id,)).fetchone():
            raise ValueError('该记录已有报告，不能通过重试覆盖其报文')
        if not os.path.isfile(row['path']):
            raise ValueError('原始抓包文件不存在，请先恢复文件')
        conn.execute('DELETE FROM frames WHERE capture_id=?', (capture_id,))
        conn.execute("UPDATE captures SET status='importing',error=NULL,frame_count=0,first_ts=NULL,last_ts=NULL,"
                     "protocols='[]',decoder_version=NULL,import_fingerprint=NULL,size=?,import_pid=? WHERE id=?",
                     (_safe_size(row['path']), os.getpid(), capture_id))
        path = row['path']
    _launch_import(capture_id, path)
    return capture_id


def import_sync(capture_id: str, path: str, tshark_path: Optional[str] = None) -> None:
    """同步执行导入(后台线程与测试共用)。任何异常落到 captures.error。"""
    tshark = (tshark_service.resolve_tshark() if tshark_path is None
              else tshark_service.resolve_tshark(tshark_path))
    if not tshark:
        db.execute(_UPDATE_ERROR, ("未找到 tshark,请在设置里指定路径", capture_id))
        return
    if not os.path.isfile(path):
        db.execute(_UPDATE_ERROR, (f"文件不存在:{path}", capture_id))
        return

    protocols = set()
    first_ts = None
    last_ts = None
    total = 0
    batch: List[tuple] = []
    stderr_msg = ""
    try:
        db.execute('UPDATE captures SET decoder_version=?,import_fingerprint=? WHERE id=?',
                   (tshark_service.decoder_version(tshark), comparison_context.RULES_FINGERPRINT, capture_id))
        with _stderr_file() as errf:
            for layers in tshark_service.iter_ek(tshark, tshark_service.ek_read_args(path), stderr_file=errf):
                frame = tshark_service.parse_ek_layers(layers)
                if frame is None:
                    continue
                ts = frame["ts"]
                first_ts = ts if first_ts is None else min(first_ts, ts)
                last_ts = ts if last_ts is None else max(last_ts, ts)
                if frame["proto"]:
                    protocols.add(frame["proto"])
                batch.append((
                    capture_id, frame["no"], ts, frame["src"], frame["dst"],
                    frame["sport"], frame["dport"], frame["proto"], frame["length"],
                    frame["info"], frame["stream"],
                    json.dumps(frame["analysis"], ensure_ascii=False),
                    json.dumps(frame["expert"], ensure_ascii=False),
                ))
                if len(batch) >= _BATCH:
                    db.executemany(_INSERT, batch)
                    total += len(batch)
                    db.execute(_UPDATE_PROGRESS, (total, capture_id))
                    batch.clear()
        if batch:
            db.executemany(_INSERT, batch)
            total += len(batch)
        if total == 0:
            try:
                errf.seek(0)
                stderr_msg = errf.read().decode("utf-8", errors="replace").strip()
            except Exception:
                stderr_msg = ""
            raise RuntimeError("tshark 未解出任何帧(文件损坏或格式不支持)"
                               + (f":{stderr_msg[:300]}" if stderr_msg else ""))
        db.execute(_UPDATE_META, (total, first_ts, last_ts,
                                  json.dumps(sorted(protocols), ensure_ascii=False), capture_id))
    except Exception as e:  # 任何失败都要可见,不静默
        err = f"{e} | {traceback.format_exc(limit=2)}"
        db.execute(_UPDATE_ERROR, (err[:2000], capture_id))


def import_upload_sync(file_bytes: bytes, filename: str) -> str:
    """上传文件落盘并导入。"""
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    safe = os.path.basename(filename) or "upload.pcap"
    dest = UPLOAD_DIR / f"{uuid.uuid4().hex[:8]}_{safe}"
    dest.write_bytes(file_bytes)
    return start_import(str(dest), name=safe)


class _stderr_file:
    """tshark stderr 临时文件上下文(出错时读取)。"""

    def __enter__(self):
        import tempfile
        self.f = tempfile.TemporaryFile()
        return self.f

    def __exit__(self, exc_type, exc, tb):
        self.f.close()
        return False


def _safe_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0
