# -*- coding: utf-8 -*-
"""settings / filter / kb 路由。"""
from __future__ import annotations

from typing import Optional
from copy import deepcopy
import os
import sys
from pathlib import Path

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from .. import kb, llm, tshark_service
from ..filterlang import FilterCompileError, compile_expr
from ..settings import load_settings, save_settings

router = APIRouter()


@router.get("/diagnostics/dependencies")
def dependencies():
    """Read-only readiness check: enumeration is not an actual capture test."""
    result = {"backend": {"status": "ready", "message": "后端可用"}}
    if sys.platform == "win32":
        windows = Path(os.environ.get("WINDIR", r"C:\Windows"))
        found = any((windows / arch / "Npcap" / "wpcap.dll").is_file()
                    for arch in ("System32", "SysWOW64"))
        result["npcap"] = {"status": "detected" if found else "unknown",
                           "message": "已检测到 Npcap 文件（未验证驱动运行）" if found else
                           "常用位置未检测到 Npcap 文件，安装状态待确认"}
    else:
        result["npcap"] = {"status": "not_applicable", "message": "当前平台不使用 Npcap"}
    tshark = tshark_service.resolve_tshark(load_settings().get("tshark_path"))
    if not tshark:
        result["tshark"] = {"status": "missing", "message": "未找到 TShark，请在设置中配置"}
        result["capture"] = {"status": "missing", "message": "缺少 TShark，无法检查接口"}
        return result
    try:
        interfaces = tshark_service.list_interfaces(tshark)
        candidates = [i for i in interfaces if i.get("capture")]
        # On Windows only NPF names establish a locally enumerated adapter.
        # sshdump/randpkt/custom extcap entries do not prove local driver access.
        local = [i for i in candidates if str(i.get("name", "")).casefold().startswith("\\device\\npf_")]
        count = len(local) if sys.platform == "win32" else len(candidates)
        result["tshark"] = {"status": "ready", "message": "TShark 可执行"}
        result["capture"] = {"status": "ready" if count else "unavailable",
                             "message": f"已枚举 {count} 个接口（未验证抓包权限）" if count else
                             "未确认本地抓包接口；请检查驱动、网卡及权限", "count": count,
                             "other_sources": len(candidates) - count}
    except Exception:
        # Avoid reflecting executable paths, credentials or raw subprocess output.
        result["tshark"] = {"status": "error", "message": "TShark 接口枚举失败"}
        result["capture"] = {"status": "error", "message": "请检查 TShark 路径、驱动和运行权限"}
    return result


# ---------------------------------------------------------------- 设置
class SettingsBody(BaseModel):
    tshark_path: Optional[str] = None
    llm: Optional[dict] = None
    masking: Optional[dict] = None
    kb_dir: Optional[str] = None


@router.get("/settings")
def get_settings():
    return _public_settings(load_settings())


def _public_settings(settings):
    result = deepcopy(settings)
    config = result.setdefault("llm", {})
    config["api_key_configured"] = bool(config.get("api_key"))
    config["api_key"] = ""
    return result


def _preserve_key(config, current):
    config = dict(config)
    config.pop("api_key_configured", None)
    if not config.get("api_key"):
        config["api_key"] = (current.get("llm") or {}).get("api_key", "")
    return config


@router.put("/settings")
def put_settings(body: SettingsBody):
    patch = {k: v for k, v in body.model_dump().items() if v is not None}
    if "llm" in patch:
        patch["llm"] = _preserve_key(patch["llm"], load_settings())
    return _public_settings(save_settings(patch))


@router.post("/llm/test")
def test_llm(body: SettingsBody):
    """测试当前或本次表单中的 LLM 配置,不写入设置文件。"""
    current = load_settings()
    if body.llm is not None:
        current["llm"] = _preserve_key(body.llm, current)
    try:
        reply = llm.test_connection(current)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"LLM 连接失败:{e}")
    return {"ok": True, "reply": reply}


# ---------------------------------------------------------------- 过滤器编译
class CompileBody(BaseModel):
    expr: str


@router.post("/filter/compile")
def compile_filter(body: CompileBody):
    try:
        display = compile_expr(body.expr)
    except FilterCompileError as e:
        return {"error": str(e)}
    tshark = tshark_service.resolve_tshark()
    if tshark:
        ok, err = tshark_service.validate_display_filter(tshark, display)
        if not ok:
            return {"error": err, "tshark_filter": display}
    return {"tshark_filter": display}


# ---------------------------------------------------------------- 知识库
@router.get("/kb/articles")
def kb_articles(rule_id: Optional[str] = None, q: str = ""):
    if rule_id:
        return {"articles": kb.articles_for_rule(rule_id)}
    return {"articles": kb.scan_articles(query=q)}


@router.get("/kb/articles/{article_id}")
def kb_article(article_id: str):
    """返回单篇知识库全文,供报告引用和知识库详情页打开。"""
    article = kb.article_by_id(article_id)
    if article is None:
        raise HTTPException(404, f"知识库文章不存在:{article_id}")
    return article
