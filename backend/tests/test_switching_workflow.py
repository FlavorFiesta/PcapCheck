"""Deterministic desktop switching regressions; no backend or AI requests."""
from types import SimpleNamespace

import pytest

from test_desktop_workflow import desktop, widgets
from desktop_gui import main as gui

load_reports = gui.DesktopApp._load_reports


@pytest.fixture
def pending(desktop, monkeypatch):
    jobs, callbacks, errors = [], [], []
    monkeypatch.setattr(gui.threading, 'Thread',
                        lambda target, **kw: SimpleNamespace(start=lambda: jobs.append(target)))
    monkeypatch.setattr(desktop, 'after', lambda delay, cb: callbacks.append(cb))
    monkeypatch.setattr(gui.messagebox, 'showerror', lambda *args: errors.append(args))
    def flush():
        while callbacks:
            callbacks.pop(0)()
    return SimpleNamespace(jobs=jobs, flush=flush, errors=errors)


def capture(id):
    return {'id': id, 'name': id + '.pcap', 'status': 'ready', 'frame_count': 12}


def report(id, capture_id='A'):
    return {'id': id, 'capture_id': capture_id, 'capture_name': capture_id + '.pcap',
            'created_at': '2026-11-04T01:00:00', 'findings': [], 'narrative': 'Complete'}


def select_report(app, records, index):
    app._set_reports(records)
    app.report_combo.current(index)
    app._on_report_selected()


def test_report_switch_failure_clears_old_result_and_can_retry(desktop, pending, monkeypatch):
    desktop.render_report(capture('A'), report('old'))
    def failed(path):
        raise gui.ApiError('synthetic missing report', status=404)
    monkeypatch.setattr(gui, 'api_request', failed)
    select_report(desktop, [report('old'), report('new')], 1)
    assert desktop.report is None, 'Old report must not remain exportable under the new selection'
    pending.jobs.pop()(); pending.flush()
    assert desktop.report is None and len(pending.errors) == 1
    labels = [str(w.cget('text')) for w in widgets(desktop.report_content) if isinstance(w, gui.tk.Label)]
    assert any('失败' in text for text in labels)
    monkeypatch.setattr(gui, 'api_request', lambda path: report('new'))
    desktop.report_combo.current(1); desktop._on_report_selected()
    pending.jobs.pop()(); pending.flush()
    assert desktop.report['id'] == 'new'


@pytest.mark.parametrize('destination', ['capture', 'report', 'page'])
def test_stale_report_error_is_silent(desktop, pending, monkeypatch, destination):
    desktop.render_report(capture('A'), report('old'))
    def failed(path):
        raise gui.ApiError('obsolete failure', status=500)
    monkeypatch.setattr(gui, 'api_request', failed)
    select_report(desktop, [report('pending')], 0)
    if destination == 'capture':
        desktop._select_capture(capture('B'))
    elif destination == 'report':
        desktop.render_report(capture('A'), report('new'))
    else:
        desktop.show_page('imports')
    pending.jobs.pop()(); pending.flush()
    assert pending.errors == []


@pytest.mark.parametrize('stale_error', [False, True])
def test_return_to_capture_rejects_obsolete_report_list(desktop, pending, monkeypatch, stale_error):
    monkeypatch.setattr(desktop, '_load_reports', load_reports.__get__(desktop))
    desktop._select_capture(capture('A'))
    desktop._select_capture(capture('B'))
    desktop._select_capture(capture('A'))
    monkeypatch.setattr(gui, 'api_request', lambda path: {'reports': [report('latest')]})
    pending.jobs[2](); pending.flush()
    assert desktop.report_records[0]['id'] == 'latest'
    def stale(path):
        if stale_error:
            raise gui.ApiError('obsolete list failure', status=500)
        return {'reports': [report('obsolete')]}
    monkeypatch.setattr(gui, 'api_request', stale)
    pending.jobs[0](); pending.flush()
    assert [r['id'] for r in desktop.report_records] == ['latest']


def test_removed_capture_clears_report_choices(desktop):
    desktop.render_report(capture('A'), report('old'))
    desktop._set_reports([report('old')])
    desktop._set_captures([])
    assert desktop.capture is None and desktop.report is None
    assert desktop.report_records == []
    assert not desktop.report_combo.cget('values')


@pytest.mark.parametrize('removed', [False, True])
def test_capture_change_clears_idle_report_loading_stage(desktop, removed):
    desktop.render_report(capture('A'), report('old'))
    desktop._set_stage('加载报告中…')
    desktop.report_progress.configure(value=42)
    if removed:
        desktop._set_captures([])
    else:
        desktop._select_capture(capture('B'))
    assert '加载报告中' not in desktop.stage_label.cget('text')
    assert float(desktop.report_progress.cget('value')) == 0


@pytest.mark.parametrize('method', ['analyze_selected', 'analyze_ai_direct', 'run_ai_analysis'])
def test_obsolete_analysis_failure_does_not_replace_current_status(desktop, pending, monkeypatch, method):
    desktop.captures = [capture('A'), capture('B')]
    desktop.render_report(capture('A'), report('old'))
    def failed(*args, **kwargs):
        raise gui.ApiError('obsolete analysis failure', status=500)
    monkeypatch.setattr(gui, 'api_request', failed)
    getattr(desktop, method)()
    desktop._select_capture(capture('B'))
    desktop._set_status('Current file B')
    pending.jobs.pop()(); pending.flush()
    assert pending.errors == []
    assert desktop.status.cget('text') == 'Current file B'
    assert not desktop.busy
    assert not getattr(desktop, 'ai_busy', False)


@pytest.mark.parametrize('method', ['analyze_selected', 'analyze_ai_direct', 'run_ai_analysis'])
def test_current_analysis_failure_is_visible_and_releases_busy(desktop, pending, monkeypatch, method):
    desktop.captures = [capture('A')]
    desktop.render_report(capture('A'), report('old'))
    def failed(*args, **kwargs):
        raise gui.ApiError('current analysis failure', status=500)
    monkeypatch.setattr(gui, 'api_request', failed)
    getattr(desktop, method)()
    pending.jobs.pop()(); pending.flush()
    assert len(pending.errors) == 1
    assert '失败' in desktop.status.cget('text')
    if method != 'run_ai_analysis':
        assert desktop.stage_label['text'] == '诊断失败'
        assert not desktop.report_progress.winfo_manager() and desktop.report is None
    assert not desktop.busy and not getattr(desktop, 'ai_busy', False)


def test_late_report_success_cannot_replace_newer_report(desktop, pending, monkeypatch):
    desktop.render_report(capture('A'), report('old'))
    select_report(desktop, [report('pending')], 0)
    desktop.render_report(capture('A'), report('latest'))
    monkeypatch.setattr(gui, 'api_request', lambda path: report('pending'))
    pending.jobs.pop()(); pending.flush()
    assert desktop.report['id'] == 'latest'
    assert pending.errors == []


def test_report_browse_shortcut_uses_selected_id_and_preserves_context(desktop):
    a, b = capture("A"), capture("B")
    b["name"] = a["name"]
    desktop._set_captures([a, b])
    pane = desktop.browse_view
    pane.list_loader.dispatch = lambda fn: fn()
    shortcut = desktop.report_browse_btn
    assert shortcut["state"] == "disabled"
    desktop._select_capture(a)
    assert shortcut["state"] == "normal"
    shortcut.invoke()
    assert desktop._current_page == "browse" and pane.capture == a
    pane.apply("port==443")
    desktop.nav_buttons["report"].invoke()
    shortcut.invoke()
    assert pane.expression == "port==443"
    desktop.nav_buttons["report"].invoke()
    desktop.render_report(b, report("RB", "B"))
    desktop._set_busy(True)
    assert shortcut["state"] == "disabled"
    desktop._set_busy(False)
    shortcut.invoke()
    assert pane.capture == b and pane.expression == ""
    desktop.nav_buttons["report"].invoke()
    assert desktop.report["id"] == "RB"
    assert not any("/analyze" in path for path, _ in desktop._test_requests)
    desktop._set_captures([a])
    assert shortcut["state"] == "disabled"


def test_sidebar_has_no_duplicate_icon_and_shortcut_fits(desktop):
    desktop.attributes("-alpha", 0)
    desktop.deiconify()
    desktop._set_captures([capture("A")])
    desktop._select_capture(capture("A"))
    for size in ("1500x900", "1000x560"):
        desktop.geometry(size)
        desktop.update()
        assert not any(w.cget("image") for w in widgets(desktop.sidebar) if isinstance(w, gui.tk.Label))
        for w in (desktop.report_capture_combo, desktop.report_browse_btn, desktop.analyze_btn, desktop.ai_btn):
            assert w.winfo_ismapped()
            assert w.winfo_rootx() + w.winfo_width() <= desktop.winfo_rootx() + desktop.winfo_width()
            assert w.winfo_rooty() + w.winfo_height() <= desktop.winfo_rooty() + desktop.winfo_height()
