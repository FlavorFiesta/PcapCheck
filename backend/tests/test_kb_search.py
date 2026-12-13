"""Regression checks for bundled knowledge articles and search endpoints."""
import re
from pathlib import Path

import pytest

from app import kb, settings
from app.api.settings_api import kb_articles
from app.rules import all_rule_ids


@pytest.fixture
def library(monkeypatch):
    folder = str(Path(__file__).resolve().parents[2] / "docs/kb")
    monkeypatch.setattr(settings, "load_settings", lambda: {"kb_dir": folder})
    return folder


def test_rule_queries_are_exact_and_primary_first(library):
    for rid in all_rule_ids():
        ids = kb.match_kb_ids([rid])
        short = rid.split("_")[0].lower()
        assert ids and kb.article_by_id(ids[0])["kind"] == "rule"
        assert [a["id"] for a in kb_articles(short)["articles"]] == ids
        assert [a["id"] for a in kb_articles(q=short)["articles"]] == ids
        assert [a["id"] for a in kb_articles(rid)["articles"]] == ids
    assert "cross-zone-unreachable" in kb.match_kb_ids(["S18_TCP_CONNECT_TIMEOUT"])
    assert kb_articles("R0")["articles"] == []
    assert kb_articles(q="R01_UNKNOWN")["articles"] == []


@pytest.mark.parametrize("query,expected", [
    ("网页打不开", "dns-failure"), ("端口不通", "tcp-connect-timeout"),
    ("wi fi", "wifi-roaming-dropout"), ("重传风暴", "retrans-storm"),
    ("HTTP 502", "http-5xx"), ("无法获取IP", "dhcp-failure"),
    ("Zero Window", "zero-window"), ("无线掉线", "wifi-roaming-dropout"),
])
def test_desktop_web_search(library, query, expected):
    rows = kb_articles(q=query)["articles"]
    assert rows[0]["id"] == expected
    assert all("content" not in a for a in rows)


def test_body_search_and_custom_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "load_settings", lambda: {"kb_dir": str(tmp_path)})
    assert kb_articles(q="专有词")["articles"] == []
    path = tmp_path / "custom.md"
    path.write_text("---\ntitle: 外部文章\nrule_ids: [X33_CUSTOM]\n---\n专有词测试", encoding="utf8")
    assert kb_articles(q="专有词")["articles"][0]["id"] == "custom"
    assert kb_articles("X33")["articles"][0]["content"] == "专有词测试"
    path.write_text("已更新", encoding="utf8")
    assert not kb_articles(q="专有词")["articles"]


def test_no_known_broken_examples(library):
    for path in Path(library).glob("*.md"):
        text = path.read_text(encoding="utf8")
        assert "arp.duplicate-address-detected==" not in text
        assert "dhcp.option.requested_ip " not in text
        assert " | uniq " not in text and " | wc " not in text
        for command in re.findall(r"`(tshark [^`]+)`", text):
            assert not (" -w " in command and " -Y " in command)


def test_report_titles_keep_ids_and_fallback(library, monkeypatch):
    from app.api import reports
    ids = ["arp-conflict", "custom-missing"]
    monkeypatch.setattr(reports, "_load", lambda _: {"findings": [{"kb_ids": ids}]})
    finding = reports.report_detail("sample")["findings"][0]
    assert finding["kb_ids"] == ids
    assert finding["kb_titles"] == {"arp-conflict": "ARP IP 地址冲突"}
