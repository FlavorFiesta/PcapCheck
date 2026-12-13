# -*- coding: utf-8 -*-
"""知识库:扫描 docs/kb 下的 Markdown 文章与 frontmatter。

frontmatter(--- 包围的 YAML 子集)支持字段:
  title, rule_ids, protocols, symptoms, severity, aliases, kind
rule_ids 支持 `[R01, R02]` 或 `R01,R02` 两种写法。
目录不存在/无文章时返回空列表,不报错(RAG V1 兜底:按 rule_ids 匹配全文)。
"""
from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger(__name__)

_LIST_RE = re.compile(r"[\[\]]")


def _parse_value(raw: str):
    """frontmatter 值解析:[a, b] / 逗号分隔 -> 列表;true/false/整数 -> 对应类型;其余 -> 标量。"""
    raw = raw.strip()
    if raw.startswith("[") and raw.endswith("]"):
        items = _LIST_RE.sub("", raw).split(",")
    elif raw in ("true", "false"):
        return raw == "true"
    elif re.fullmatch(r"\d+", raw):
        return int(raw)
    elif "," in raw:                       # rule_ids: R01,R02 写法
        items = raw.split(",")
    else:
        return raw.strip("'\"")
    return [x.strip().strip("'\"") for x in items if x.strip()]


def _as_list(v) -> list:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]


def parse_frontmatter(text: str) -> tuple:
    """返回 (meta dict, 正文)。无 frontmatter 时 meta 为空。"""
    meta: Dict[str, Any] = {}
    body = text
    if text.startswith("---"):
        # 严格一点的解析:第一行必须是 ---
        lines = text.splitlines()
        if lines and lines[0].strip() == "---":
            end = None
            for i in range(1, len(lines)):
                if lines[i].strip() == "---":
                    end = i
                    break
            if end is not None:
                for line in lines[1:end]:
                    if ":" not in line or line.strip().startswith("#"):
                        continue
                    key, _, val = line.partition(":")
                    meta[key.strip().lower()] = _parse_value(val)
                body = "\n".join(lines[end + 1:]).lstrip("\n")
    return meta, body


def _root(kb_dir):
    if not kb_dir:
        from . import settings as app_settings
        kb_dir = app_settings.load_settings().get("kb_dir")
    return Path(kb_dir) if kb_dir else None


def _read(path):
    meta, body = parse_frontmatter(path.read_text(encoding="utf-8-sig", errors="replace"))
    rules = [str(r) for r in _as_list(meta.get("rule_ids"))]
    return {
        "id": path.stem,
        "title": ", ".join(map(str, _as_list(meta.get("title") or path.stem))),
        "rule_ids": rules,
        "protocols": _as_list(meta.get("protocols")),
        "symptoms": meta.get("symptoms") or "",
        "aliases": _as_list(meta.get("aliases")),
        "severity": meta.get("severity") or "",
        "kind": meta.get("kind") or ("rule" if rules else "topic"),
        "pending_review": "未经人工审核" in body[:150],
        "file": str(path),
        "content": body,
    }


def _articles(kb_dir):
    root = _root(kb_dir)
    if root and root.is_dir():
        for path in sorted(root.glob("*.md")):
            try:
                if path.is_file() and path.resolve().parent == root.resolve():
                    yield _read(path)
            except OSError:
                continue


def _normalize(value):
    return re.sub(r"[\s-]+", "", str(value).casefold())


def _rule_match(article, query):
    return any(query in (rid.casefold(), rid.partition("_")[0].casefold())
               for rid in article["rule_ids"])


def _rank(article, query):
    if not query:
        return 0
    if _rule_match(article, query):
        return 0
    if re.fullmatch(r"[a-z]\d{2}(_.*)?", query):
        return None  # A rule mentioned only in the body is not a linked article.
    key = _normalize(query)
    if not key:
        return None
    if key in (_normalize(article["title"]), _normalize(article["id"])):
        return 1
    if any(key == _normalize(a) for a in article["aliases"]):
        return 2
    for score, field in enumerate(("title", "protocols", "symptoms", "aliases", "id", "content"), 3):
        if key in _normalize(article[field]):
            return score
    return None


def scan_articles(kb_dir: Optional[str] = None, *, query: str = "") -> List[Dict[str, Any]]:
    """搜索元数据与正文，列表只返回元数据。"""
    query = query.strip().casefold()
    hits = []
    for article in _articles(kb_dir):
        score = _rank(article, query)
        if score is not None:
            article.pop("content")
            hits.append((score, article))
    if query:
        hits.sort(key=lambda pair: (pair[0], pair[1]["kind"] == "topic"))
    return [article for _, article in hits]


def article_by_id(article_id: str, kb_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    root = _root(kb_dir)
    if not root:
        return None
    path = root / f"{article_id}.md"
    if path.parent != root or not path.is_file() or path.resolve().parent != root.resolve():
        return None
    return _read(path)


def _linked(articles, rule_id):
    key = rule_id.strip().casefold()
    return sorted((a for a in articles if _rule_match(a, key)), key=lambda a: a["kind"] == "topic")


def articles_for_rule(rule_id: str, kb_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    """按完整 ID 或短号取文章，规则说明优先于相关专题。"""
    return _linked(_articles(kb_dir), rule_id)


def match_by_rule(rule_ids, kb_dir=None):
    """Read the local library once per report, keeping rule articles first."""
    articles = scan_articles(kb_dir) if rule_ids else []
    return {rid: [a["id"] for a in _linked(articles, rid)] for rid in rule_ids}


def match_kb_ids(rule_ids: List[str], kb_dir: Optional[str] = None) -> List[str]:
    """按规则顺序关联，去重并保留首个匹配位置。"""
    if not rule_ids:
        return []
    groups = match_by_rule(rule_ids, kb_dir)
    return list(dict.fromkeys(aid for rid in rule_ids for aid in groups[rid]))
