"""Regression coverage for the October review; no cloud requests or user data."""
import json
import socket
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app import llm
from app.api import live_api, reports
from desktop_gui import main as gui


class ImmediateThread:
    def __init__(self, target, args=(), **kwargs):
        self.target, self.args = target, args

    def start(self):
        self.target(*self.args)


def test_history_report_syncs_next_analysis_capture(monkeypatch):
    a = {'id': 'A', 'name': 'a.pcap', 'frame_count': 1}
    b = {'id': 'B', 'name': 'b.pcap', 'frame_count': 1}
    owner = Mock()
    owner.capture, owner.captures, owner.busy = a, [a, b], False
    owner._report_generation = 0
    owner._capture_suffixes = {}
    owner.TIER_META = gui.DesktopApp.TIER_META
    value = ['a.pcap（1 帧）']
    owner.report_capture_var.get.side_effect = lambda: value[0]
    owner.report_capture_var.set.side_effect = lambda label: value.__setitem__(0, label)
    owner._capture_label = lambda c: gui.DesktopApp._capture_label(owner, c)
    owner._capture_by_label = lambda label: gui.DesktopApp._capture_by_label(owner, label)
    owner._select_capture = lambda c: gui.DesktopApp._select_capture(owner, c)
    owner._is_ai_direct.return_value = False
    owner.render_report = lambda c, r: gui.DesktopApp.render_report(owner, c, r)
    owner.after = lambda delay, cb: None
    monkeypatch.setattr(gui.tk, 'Frame', Mock())
    monkeypatch.setattr(gui.tk, 'Label', Mock())
    monkeypatch.setattr(gui.tk, 'Button', Mock())
    # This test exercises capture selection, not Tk geometry. The new Frame
    # subclass retains its real base even when tkinter.Frame is mocked above.
    monkeypatch.setattr(gui, 'Disclosure', Mock())
    gui.DesktopApp._open_history_report(owner, {'id': 'RB', 'capture_id': 'B', 'findings': []})
    requests = []
    def request(path, *args, **kwargs):
        requests.append(path)
        return {'report_id': 'RB'} if path.endswith('/analyze') else {'id': 'RB', 'capture_id': 'B'}
    monkeypatch.setattr(gui, 'api_request', request)
    monkeypatch.setattr(gui.threading, 'Thread', ImmediateThread)
    gui.DesktopApp.analyze_selected(owner)
    assert owner.capture['id'] == 'B'
    assert requests[0] == '/api/captures/B/analyze'


@pytest.mark.parametrize('superseded', [False, True])
def test_live_analysis_respects_new_report_request(monkeypatch, superseded):
    callbacks, rendered = [], []
    owner = SimpleNamespace(live_running=False, capture={'id': 'A'}, _report_generation=0,
        after=lambda delay, cb: callbacks.append(cb),
        render_report=lambda c, r: rendered.append(r['id']),
        refresh_captures=lambda: None, refresh_history=lambda: None)
    def request(path, *args, **kwargs):
        if path == '/api/live/analyze': return {'capture_id': 'LIVE', 'report_id': 'RLIVE'}
        if path.startswith('/api/captures/'): return {'id': 'LIVE'}
        return {'id': 'RLIVE', 'capture_id': 'LIVE'}
    monkeypatch.setattr(gui, 'api_request', request)
    monkeypatch.setattr(gui.threading, 'Thread', ImmediateThread)
    gui.DesktopApp.analyze_live(owner)
    if superseded:
        gui._new_report_request(owner)
    for cb in callbacks: cb()
    assert rendered == ([] if superseded else ['RLIVE'])


def test_ai_refresh_uses_bounded_database_query(monkeypatch):
    from app import analysis
    report = {'id': 'R', 'capture_id': 'A', 'analysis_mode': 'ai_direct'}
    monkeypatch.setattr(reports, '_load', lambda _: report)
    monkeypatch.setattr(reports, 'load_settings', lambda: {})
    monkeypatch.setattr(reports.llm, 'is_configured', lambda _: True)
    monkeypatch.setattr(reports.db, 'query_one', lambda *a: {'id': 'A', 'frame_count': 1000000})
    monkeypatch.setattr(reports.db, 'row_to_dict', lambda r: r)
    monkeypatch.setattr(reports.db, 'execute', lambda *a: None)
    def query(sql, args):
        assert 'LIMIT 160' in sql and 'LIMIT 40' in sql, 'AI refresh loads unbounded frames'
        return []
    monkeypatch.setattr(analysis.db, 'query', query)
    monkeypatch.setattr(reports.llm, 'generate_direct_analysis', lambda *a: 'result')
    assert reports.report_ai('R')['id'] == 'R'


@pytest.mark.parametrize('numbers', [list(range(1, 162)), list(range(1, 201)),
    list(range(1, 161)) + list(range(961, 1001))])
def test_direct_ai_sends_every_preselected_frame(monkeypatch, numbers):
    sent = []
    def chat(url, key, model, messages):
        sent.extend(json.loads(line)['no'] for line in messages[1]['content'].splitlines()
                    if line.startswith('{"no":'))
        return 'ok'
    monkeypatch.setattr(llm, '_chat', chat)
    cfg = {'llm': {'enabled': True, 'base_url': 'https://invalid.example', 'model': 'fake'}}
    llm.generate_direct_analysis({'frame_count': 1000}, [{'no': n} for n in numbers], cfg)
    assert sent == numbers


def test_late_ai_result_does_not_replace_new_capture(monkeypatch):
    callbacks, rendered = [], []
    a = {'id': 'A'}
    owner = SimpleNamespace(capture=a, busy=False,
        report_capture_var=SimpleNamespace(get=lambda: 'A'), _capture_by_label=lambda _: a,
        _set_busy=lambda _: None, _render_empty_report=lambda _: None, root_status=lambda _: None,
        _set_status=lambda _: None,
        after=lambda delay, cb, *args: callbacks.append(lambda: cb(*args)),
        render_report=lambda c, r: rendered.append(r), _load_reports=lambda _: None,
        refresh_captures=lambda: None)
    monkeypatch.setattr(gui.threading, 'Thread', ImmediateThread)
    monkeypatch.setattr(gui, 'api_request', lambda path, *args, **kw:
        {'report_id': 'RA'} if '/analyze' in path else {'id': 'RA', 'capture_id': 'A'})
    gui.DesktopApp.analyze_ai_direct(owner)
    owner.capture = {'id': 'B'}
    for cb in callbacks:
        cb()
    assert not rendered


def test_old_narrative_does_not_replace_new_report(monkeypatch):
    rendered = []
    owner = SimpleNamespace(capture={'id': 'A'}, report={'id': 'NEW'},
        after=lambda delay, cb, *args: cb(*args), render_report=lambda c, r: rendered.append(r))
    monkeypatch.setattr(gui.threading, 'Thread', ImmediateThread)
    monkeypatch.setattr(gui, 'api_request', lambda *args, **kw:
        {'id': 'OLD', 'capture_id': 'A', 'narrative': 'ready'})
    gui.DesktopApp._poll_report_narrative(owner, 'OLD', {'id': 'A'}, attempts=1)
    assert not rendered


def test_delayed_narrative_keeps_original_generation(monkeypatch):
    delayed, rendered = [], []
    owner = SimpleNamespace(capture={'id': 'A'}, report={'id': 'OLD'},
        after=lambda delay, cb: delayed.append(cb) if delay else cb(),
        render_report=lambda c, r: rendered.append(r))
    monkeypatch.setattr(gui.threading, 'Thread', ImmediateThread)
    responses = iter([{'id': 'OLD', 'capture_id': 'A'},
                      {'id': 'OLD', 'capture_id': 'A', 'narrative': 'ready'}])
    monkeypatch.setattr(gui, 'api_request', lambda *args, **kw: next(responses))
    gui.DesktopApp._poll_report_narrative(owner, 'OLD', {'id': 'A'}, attempts=2)
    gui._new_report_request(owner)
    assert len(delayed) == 1
    delayed[0]()
    assert not rendered


def test_report_selection_latest_request_wins(monkeypatch):
    callbacks, rendered = [], []
    combo = Mock()
    combo.current.return_value = 0
    owner = SimpleNamespace(capture={'id': 'A'}, report_combo=combo,
        report_records=[{'id': 'OLD'}, {'id': 'NEW'}],
        _render_empty_report=Mock(), report_progress=Mock(), _set_stage=Mock(),
        after=lambda delay, cb: callbacks.append(cb),
        render_report=lambda c, r: rendered.append(r['id']))
    monkeypatch.setattr(gui.threading, 'Thread', ImmediateThread)
    monkeypatch.setattr(gui, 'api_request', lambda path, **kw:
        {'id': path.rsplit('/', 1)[-1], 'capture_id': 'A'})
    gui.DesktopApp._on_report_selected(owner)
    combo.current.return_value = 1
    gui.DesktopApp._on_report_selected(owner)
    for cb in reversed(callbacks):
        cb()
    assert rendered == ['NEW']


def test_snaplen_is_not_interpreted_as_packet_limit(monkeypatch):
    captured = {}
    def start(iface, frame_limit=None, tshark_path=None, snaplen=None):
        captured.update(frame_limit=frame_limit, snaplen=snaplen)
        return captured
    monkeypatch.setattr(live_api.MANAGER, 'start', start)
    monkeypatch.setattr(live_api, 'load_settings', lambda: {})
    live_api.live_start(live_api.LiveStartBody(iface='fake', snaplen=128, frame_limit=5))
    assert captured == {'snaplen': 128, 'frame_limit': 5}


def test_ai_coverage_shows_sample_not_zero_rule_counts():
    report = {'analysis_mode': 'ai_direct', 'coverage': {
        'mode': 'ai_direct', 'frame_count': 1000, 'sampled_frames': 200}}
    text = gui.report_coverage_text(report)
    assert '200' in text and '1000' in text and '未运行' in text
    assert 'error' not in text and 'warn' not in text
    exported = '\n'.join(reports._coverage_lines_md(report['coverage']))
    assert '200' in exported and '1000' in exported
    exported_html = '\n'.join(reports._coverage_lines_html(report['coverage']))
    assert '200' in exported_html and '1000' in exported_html


def test_port_selection_falls_back_from_occupied_port():
    with socket.socket() as occupied:
        occupied.bind(('127.0.0.1', 0))
        occupied.listen()
        old_port = occupied.getsockname()[1]
        selected = gui.choose_backend_port(old_port)
        assert selected != old_port
        # On Windows an immediate rebind can briefly fail after closing the
        # selection socket. Keep the original listener open and verify the
        # same selected port, with one bounded retry only for WSAEADDRINUSE.
        for attempt in range(2):
            with socket.socket() as probe:
                try:
                    probe.bind(('127.0.0.1', selected))
                    probe.listen()
                    break
                except OSError as exc:
                    if attempt or getattr(exc, "winerror", None) != 10048:
                        raise
                    time.sleep(0.05)


def test_live_websocket_uses_selected_backend(monkeypatch):
    monkeypatch.setattr(gui, 'BASE_URL', 'http://127.0.0.1:12345')
    assert gui.live_websocket_url() == 'ws://127.0.0.1:12345/ws/live'


def test_live_manager_passes_snaplen_to_tshark(monkeypatch, tmp_path):
    from app import live
    commands = []
    monkeypatch.setattr(live, 'DATA_DIR', tmp_path)
    monkeypatch.setattr(live, 'ensure_dirs', lambda: None)
    monkeypatch.setattr(live.tshark_service, 'resolve_tshark', lambda _: 'fake')
    proc = Mock()
    proc.poll.return_value = 0
    monkeypatch.setattr(live.tshark_service, '_popen',
        lambda exe, args, **kw: commands.append(args) or proc)
    monkeypatch.setattr(live.threading, 'Thread', Mock())
    manager = live.LiveManager()
    try:
        manager.start('fake', frame_limit=5, snaplen=128)
        assert commands[0][commands[0].index('-s') + 1] == '128'
        assert manager._frame_limit == 5
    finally:
        manager.stop()


def test_real_backend_starts_on_fallback_port(monkeypatch, tmp_path):
    """Actual child startup with isolated data, health, origin and WS checks."""
    import asyncio
    import shutil
    import urllib.request
    import urllib.error
    import websockets
    backend = tmp_path / 'backend'
    shutil.copytree(Path(__file__).resolve().parents[1] / 'app', backend / 'app',
                    ignore=shutil.ignore_patterns('__pycache__'))
    monkeypatch.setattr(gui, 'BACKEND', backend)
    monkeypatch.setattr(gui, 'RUNTIME_DATA', tmp_path / 'data')
    select = gui.choose_backend_port
    with socket.socket() as occupied:
        occupied.bind(('127.0.0.1', 0))
        occupied.listen()
        port = occupied.getsockname()[1]
        monkeypatch.setattr(gui, 'BASE_URL', f'http://127.0.0.1:{port}')
        monkeypatch.setattr(gui, 'choose_backend_port', lambda preferred=8123: select(port))
        child = gui.ensure_backend()
        try:
            assert child is not None
            assert gui.BASE_URL != f'http://127.0.0.1:{port}'
            assert gui.api_request('/api/health')['application'] == 'PcapCheck'
            for origin, allowed in [(gui.BASE_URL, True), ('https://untrusted.example', False)]:
                req = urllib.request.Request(gui.BASE_URL + '/api/captures', headers={'Origin': origin})
                if allowed:
                    with urllib.request.urlopen(req, timeout=5) as response:
                        assert json.load(response) == {'captures': []}
                else:
                    with pytest.raises(urllib.error.HTTPError) as exc:
                        urllib.request.urlopen(req, timeout=5)
                    assert exc.value.code == 403
            async def websocket_status():
                async with websockets.connect(gui.live_websocket_url(), origin=gui.BASE_URL) as ws:
                    return json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
            assert asyncio.run(websocket_status())['type'] == 'status'
        finally:
            if child is not None:
                child.terminate()
                child.wait(timeout=10)
