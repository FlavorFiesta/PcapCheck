"""Serial, session-local import queue. Worker threads never access Tk widgets."""
from dataclasses import dataclass, field
import os
from pathlib import Path
from uuid import uuid4
from urllib.parse import quote

try:
    from .inspection import LatestRequest
except ImportError:
    from inspection import LatestRequest

SUFFIXES = ('.pcap', '.pcapng', '.cap', '.pcap.gz', '.pcapng.gz')
LABELS = {'queued': '等待中', 'submitting': '提交中', 'importing': '解析中',
          'ready': '已就绪', 'failed': '失败', 'invalid': '文件无效', 'uncertain': '状态待确认'}


@dataclass
class ImportTask:
    path: Path
    id: str = field(default_factory=lambda: uuid4().hex)
    state: str = 'queued'
    capture_id: str = ''
    frames: int = 0
    message: str = ''
    restart: bool = False
    capture: dict = field(default_factory=dict)


class ImportQueue:
    def __init__(self, owner, request, on_change, on_ready, dispatch=None):
        self.owner, self.request = owner, request
        self.on_change, self.on_ready = on_change, on_ready
        self.tasks = []
        self.active = None
        self.paused = False
        self.closed = False
        self.timer = None
        self.loader = LatestRequest(owner, self._request, dispatch=dispatch)

    @staticmethod
    def validate(path):
        if not str(path).lower().endswith(SUFFIXES):
            return '不支持的文件格式；请选择 PCAP、PCAPNG、CAP 或 gzip 抓包'
        if not path.is_file():
            return '文件不存在或不可访问；恢复文件后可重试'
        return ''

    def add(self, paths):
        if self.closed: return 0
        known = {os.path.normcase(str(t.path)) for t in self.tasks}
        added = 0
        for path in paths:
            path = Path(path).resolve()
            key = os.path.normcase(str(path))
            if key in known: continue
            if len(self.tasks) >= 200: break
            task = ImportTask(path)
            task.message = self.validate(path)
            if task.message: task.state = 'invalid'
            self.tasks.append(task); known.add(key); added += 1
        self.on_change()
        self._advance()
        return added

    def pause(self):
        self.paused = True
        self.on_change()

    def resume(self):
        if any(t.state == 'uncertain' for t in self.tasks):
            self.paused = True
        else:
            self.paused = False
        self.on_change()
        self._advance()

    def retry_capture(self, capture):
        """Reattach a failed import after an application restart."""
        if self.closed or self.active or capture.get("status") != "error":
            return
        task = next((item for item in self.tasks if item.capture_id == capture["id"]), None)
        if task is None:
            if len(self.tasks) >= 200:
                raise ValueError("本次会话的队列已满，请等待任务结束后重新打开应用。")
            task = ImportTask(Path(capture["path"]), state="failed", capture_id=capture["id"])
            self.tasks.append(task)
        self.retry(task.id)

    def retry(self, task_id):
        if self.closed or self.active: return
        task = next((t for t in self.tasks if t.id == task_id), None)
        if not task or task.state not in ('failed', 'invalid', 'uncertain'): return
        # An unresolved earlier submit may still be parsing: resolve it first.
        if any(t.state == 'uncertain' and t is not task for t in self.tasks): return
        # Resolving an accepted task only reads server state, even if the source
        # has since moved. Starting/restarting parsing still requires the file.
        resolving = task.state == 'uncertain' and bool(task.capture_id)
        error = '' if resolving else self.validate(task.path)
        if error:
            task.message = error
            if task.state != 'uncertain': task.state = 'invalid'
            self.on_change(); return
        task.restart = task.state in ('failed', 'invalid') and bool(task.capture_id)
        task.message = ''
        self._begin(task)

    def _advance(self):
        if self.closed or self.active or self.paused: return
        task = next((t for t in self.tasks if t.state == 'queued'), None)
        if task: self._begin(task)

    def _begin(self, task):
        self.active = task
        task.state = 'submitting' if not task.capture_id or task.restart else 'importing'
        self.on_change()
        self._send(task)

    def _request(self, operation):
        path, method, body = operation
        try:
            if method == 'POST':
                capabilities = self.request('/api/import-capabilities', 'GET', None, timeout=15)
                if not isinstance(capabilities, dict) or not all(
                        capabilities.get(key) is True for key in ('idempotent_import', 'retry_import')):
                    raise RuntimeError('后端不支持安全批量导入，请先重启并更新后端')
            return self.request(path, method, body, timeout=75), None, None
        except Exception as exc:
            return None, str(exc), getattr(exc, 'status', None)

    def _send(self, task):
        self.timer = None
        if self.closed: return
        if task.restart:
            operation = ('/api/captures/' + quote(task.capture_id, safe='') + '/retry-import', 'POST', None)
        elif task.capture_id:
            operation = ('/api/captures/' + quote(task.capture_id, safe=''), 'GET', None)
        else:
            operation = ('/api/captures/import', 'POST', {'path': str(task.path), 'request_id': task.id})
        self.loader.load(operation, lambda result: self._received(task, operation[1], result),
                         lambda error: self._uncertain(task, error))

    def _received(self, task, method, result):
        data, error, status = result
        if error:
            if status is not None and 400 <= status < 500 and status not in (408, 429):
                self._finish(task, 'failed', error)
            else:
                self._uncertain(task, error)
            return
        if not isinstance(data, dict):
            self._uncertain(task, '服务返回了无法识别的结果'); return
        if method == 'POST':
            capture_id = data.get('capture_id')
            if capture_id != (task.capture_id or task.id):
                if not task.capture_id and isinstance(capture_id, str) and 0 < len(capture_id) <= 128:
                    task.capture_id = capture_id
                self._uncertain(task, '服务未返回预期的任务标识，请确认后端已更新'); return
            task.capture_id = capture_id
            task.restart = False
            task.state = 'importing'
        else:
            if data.get('id') != task.capture_id:
                self._uncertain(task, '捕获标识不一致'); return
            if data.get('path') and os.path.normcase(os.path.abspath(data['path'])) != os.path.normcase(str(task.path)):
                self._uncertain(task, '捕获文件路径不一致'); return
            task.frames = data.get('frame_count') or 0
            if data.get('status') == 'ready':
                task.capture = data
                self._finish(task, 'ready', '导入完成；尚未运行诊断')
                self.on_ready(data)
                return
            if data.get('status') == 'error':
                self._finish(task, 'failed', str(data.get('error') or '解析失败')); return
            if data.get('status') != 'importing':
                self._uncertain(task, '未知解析状态'); return
        self.on_change()
        self.timer = self.owner.after(500, lambda: self._send(task))

    def _finish(self, task, state, message):
        task.state, task.message = state, message
        self.active = None
        self.on_change()
        self._advance()

    def _uncertain(self, task, error):
        self.paused = True
        task.state = 'uncertain'
        task.message = f'请求失败，后台可能仍在运行：{error}。请重试确认状态；未取消后台任务。'
        task.restart = False
        self.active = None
        self.on_change()

    def close(self):
        self.closed = True
        self.loader.close()
        if self.timer is not None:
            self.owner.after_cancel(self.timer)
            self.timer = None
