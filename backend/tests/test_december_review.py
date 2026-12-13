"""Regression checks for the capture, export and reader workflows."""
from types import SimpleNamespace

import pytest

from app import db, imports, tshark_service
from app.api import captures, reports
from app.rules.r05_arp_conflict import check
from test_desktop_workflow import desktop, widgets


@pytest.mark.parametrize("ip,other,expected", [
    ("0.0.0.0", "02:00:00:00:00:02", False),
    ("192.0.2.10", "?", False),
    ("192.0.2.10", "02:00:00:00:00:02", True),
])
def test_arp_requires_two_known_claimants(ip, other, expected):
    frames = [{"no": n, "analysis": [f"arp_sender={ip}|{mac}"]}
              for n, mac in enumerate(["02:00:00:00:00:01", other], 1)]
    assert bool(check(SimpleNamespace(frames=frames))) == expected


def test_udp_stream_zero_has_transport_even_for_dns():
    row = tshark_service.parse_ek_layers({"frame_number": ["1"], "udp_stream": ["0"],
                                         "_ws_col_protocol": ["DNS"]})
    assert row["stream"] == 0 and "udp" in row["analysis"]


@pytest.mark.parametrize("render", [reports._report_html, reports._report_markdown])
def test_raw_exports_disclose_scope_and_keep_saved_evidence(render):
    rep = dict(id="r", created_at=1, masked=1, findings=[
        dict(rule_id="R05", title="192.0.2.1", tier="confirmed", evidence_frames=list(range(1, 36)))])
    result = render(rep, dict(name="sample", frame_count=35))
    assert "未脱敏" in result and "34, 35" in result


def test_orphan_recovery_preserves_live_work_and_retry_runs_once(tmp_path, monkeypatch):
    path = tmp_path / "fixture.pcap"
    path.write_bytes(b"test")
    jobs = []
    monkeypatch.setattr(imports, "_launch_import", lambda *args: jobs.append(args))
    active = imports.start_import(str(path))
    old = imports.create_capture(str(path))
    from app.main import _startup
    _startup()
    assert captures.capture_meta(old)["status"] == "error"
    assert captures.capture_meta(active)["status"] == "importing"
    imports.retry_import(old)
    imports.retry_import(old)
    assert [args[0] for args in jobs] == [active, old]


def test_filtered_paging_reuses_scan_until_file_changes(tmp_path, monkeypatch):
    path = tmp_path / "fixture.pcap"
    path.write_bytes(b"test")
    cid = imports.create_capture(str(path))
    db.execute("UPDATE captures SET status='ready' WHERE id=?", (cid,))
    scans = []
    monkeypatch.setattr(captures, "_tshark_or_503", lambda: str(path))
    monkeypatch.setattr(tshark_service, "validate_display_filter", lambda *_: (True, ""))
    def scan(*args):
        scans.append(args)
        return [1, 2, 3]
    monkeypatch.setattr(tshark_service, "filtered_frame_numbers", scan)
    for page in range(3):
        assert captures.list_frames(cid, page, 1, "proto==tcp")["total"] == 3
    assert len(scans) == 1
    path.write_bytes(b"changed")
    captures.list_frames(cid, 0, 1, "proto==tcp")
    assert len(scans) == 2


def test_result_reader_frees_space_and_warns_about_original_export(desktop):
    desktop.render_report(dict(id="A", name="a.pcap", frame_count=15),
                          dict(id="r", capture_id="A", masked=1, findings=[]))
    labels = [str(w.cget("text")) for w in widgets(desktop.report_content) if "text" in w.keys()]
    assert not desktop.drop_zone.winfo_manager()
    assert "已脱敏" not in labels and any("未脱敏" in text for text in labels)
    desktop._render_empty_report()
    assert desktop.drop_zone.winfo_manager() == "grid"


def test_restored_retry_uses_same_capture_and_finishes(tmp_path):
    from test_batch_import import make_queue, drive
    source = tmp_path / "interrupted.pcap"
    source.write_bytes(b"sample")
    calls = []
    def request(path, method, body, **kwargs):
        calls.append((method, path))
        if method == "POST":
            return {"capture_id": "old"}
        return {"id": "old", "status": "ready", "path": str(source)}
    queue, owner, completed = make_queue(request)
    queue.retry_capture({"id": "old", "path": str(source), "status": "error"})
    drive(owner, lambda: bool(completed))
    assert calls == [("POST", "/api/captures/old/retry-import"), ("GET", "/api/captures/old")]


def test_exited_process_is_recoverable_without_restart(tmp_path):
    import subprocess
    import sys
    process = subprocess.Popen([sys.executable, "-c", "pass"])
    process.wait()
    key = imports.create_capture(str(tmp_path / "dead.pcap"))
    db.execute("UPDATE captures SET import_pid=? WHERE id=?", (process.pid, key))
    assert captures.capture_meta(key)["status"] == "error"


def test_small_window_keeps_navigation_and_status_visible(desktop):
    desktop.attributes("-alpha", 0)
    desktop.geometry("1000x560")
    desktop.deiconify()
    desktop.update()
    for button in desktop.nav_buttons.values():
        assert button.winfo_ismapped()
        assert button.winfo_height() >= 26
    assert desktop.backend_label.winfo_ismapped()
    assert desktop.backend_label.master.winfo_height() >= desktop.backend_label.master.winfo_reqheight()
    desktop.geometry("1366x768")
    desktop.update()
    assert desktop.backend_label.master.winfo_height() >= desktop.backend_label.master.winfo_reqheight()
