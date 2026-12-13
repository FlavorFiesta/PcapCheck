import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from desktop_gui import inspection
from app.api import settings_api


def test_frame_filter_and_nested_tree():
    assert inspection.frame_filter(12) == 'frame.number == 12'
    with pytest.raises(ValueError): inspection.frame_filter(0)
    assert inspection.tree_lines([{'label': 'TCP', 'children': [{'label': 'Port', 'value': 443}]}]) == ['TCP', '  Port: 443']


def test_search_keeps_article_identity_and_combines_filters():
    articles = [{'id': 'dns-timeout', 'title': 'DNS 无响应', 'protocols': ['DNS'], 'rule_ids': ['S19'], 'symptoms': '查询超时'},
                {'id': 'tcp-rst', 'title': 'TCP 重置', 'protocols': ['TCP'], 'rule_ids': ['R02']}]
    assert inspection.filter_articles(articles, 's19', 'DNS') == [articles[0]]
    assert inspection.filter_articles(articles, '超时', 'TCP') == []
    assert inspection.filter_articles([], '', '全部协议') == []


class Scheduler:
    def __init__(self): self.tasks = {}; self.counter = 0
    def after(self, delay, cb):
        self.counter += 1; self.tasks[self.counter] = cb; return self.counter
    def after_cancel(self, key): self.tasks.pop(key, None)
    def tick(self):
        tasks, self.tasks = self.tasks, {}
        for cb in tasks.values(): cb()


def test_latest_request_ignores_stale_results_and_closed_views():
    owner, jobs, shown = Scheduler(), [], []
    loader = inspection.LatestRequest(owner, lambda path: path, dispatch=jobs.append)
    loader.load('A', shown.append, shown.append)
    loader.load('B', shown.append, shown.append)
    jobs[1](); jobs[0](); owner.tick()
    assert shown == ['B']
    loader.load('C', shown.append, shown.append)
    loader.close(); jobs[2](); owner.tick()
    assert shown == ['B']


def test_latest_request_preserves_http_status_for_recovery():
    from desktop_gui.main import ApiError
    errors=[];owner=Scheduler()
    def fail(_):raise ApiError('报告已删除',status=404)
    loader=inspection.LatestRequest(owner,fail,dispatch=lambda task:task())
    loader.load('request',lambda _:None,errors.append);owner.tick()
    assert str(errors[0])=='报告已删除'
    assert errors[0].status==404


@pytest.mark.parametrize('installed,interfaces,error,expected', [
    (False, [], False, 'missing'),
    (True, [], False, 'unavailable'),
    (True, [{'name': r'\Device\NPF_{demo}', 'capture': True}], False, 'ready'),
    (True, [], True, 'error'),
])
def test_dependencies_distinguish_tools_and_capture_access(monkeypatch, installed, interfaces, error, expected):
    monkeypatch.setattr(settings_api, 'load_settings', lambda: {'tshark_path': ''})
    monkeypatch.setattr(settings_api.tshark_service, 'resolve_tshark', lambda _: 'fake.exe' if installed else '')
    def list_interfaces(path):
        if error: raise RuntimeError('permission denied')
        return interfaces
    monkeypatch.setattr(settings_api.tshark_service, 'list_interfaces', list_interfaces)
    result = settings_api.dependencies()
    assert result['capture']['status'] == expected
    assert result['backend']['status'] == 'ready'
    assert 'api_key' not in str(result)


def test_window_size_fits_work_area():
    assert inspection.window_size(1366, 768) == (1286, 648)
    assert inspection.window_size(1920, 1080) == (1500, 900)


def test_interface_enumeration_nonzero_exit_is_an_error(monkeypatch):
    service = settings_api.tshark_service
    monkeypatch.setattr(service.subprocess, 'run', lambda *a, **k:
        SimpleNamespace(returncode=2, stdout='', stderr='permission denied'))
    with pytest.raises(RuntimeError):
        service.list_interfaces('fake.exe')


@pytest.fixture
def desktop(monkeypatch):
    from desktop_gui import main as gui
    requests = []
    responses = {
        '/api/kb/articles': {'articles': [{'id': 'dns', 'title': 'DNS 排查', 'protocols': ['DNS'], 'symptoms': '超时'}]},
        '/api/kb/articles/dns': {'id': 'dns', 'title': 'DNS 排查', 'content': '# 审核提示\n仅供排查参考'},
    }
    def fetch(path, *args, **kwargs):
        requests.append((path, kwargs))
        if path.endswith('/detail'): return {'tree': [{'label': 'TCP', 'children': [{'label': 'Port', 'value': 443}]}]}
        if path.endswith('/dependencies'): return {key: {'status': 'ready', 'message': key} for key in ('backend', 'tshark', 'npcap', 'capture')}
        return responses.get(path, {})
    monkeypatch.setattr(gui, 'api_request', fetch)
    monkeypatch.setattr(gui.DesktopApp, 'refresh_captures', lambda self: None)
    monkeypatch.setattr(gui.DesktopApp, '_load_reports', lambda self, _: None)
    monkeypatch.setattr(gui.DesktopApp, 'load_settings_form', lambda self: None)
    app = gui.DesktopApp(None)
    app._test_requests = requests
    app.withdraw()
    errors = []
    app.report_callback_exception = lambda *args: errors.append(args)
    for loader in (app.dependency_loader, app.evidence_view.loader,
                   app.knowledge_view.list_loader, app.knowledge_view.body_loader,
                   app.knowledge_view.search_loader):
        loader.dispatch = lambda task: task()
    try:
        yield app
        assert not errors
    finally:
        if hasattr(app, 'import_queue'):
            app.import_queue.close()
        app.close()


def drain(loader):
    if loader.timer is not None:
        loader.owner.after_cancel(loader.timer)
        loader.timer = None
    loader._poll()


def test_comparison_panel_preserves_sides_clears_on_change_and_cancels_save(desktop, monkeypatch):
    from desktop_gui.comparison_view import ComparisonPane
    from desktop_gui import comparison_view
    from test_report_comparison import report, finding
    from app.report_comparison import compare, digest, text_lines
    a, b = report(findings=[finding()]), report('b', [finding()])
    data = compare(a,b)
    data['digest'] = digest(data)
    data['text_lines'] = text_lines(data)
    calls = []
    pane = ComparisonPane(desktop, lambda path, method, body: data,
                          lambda *args: calls.append(args), lambda capture,no: calls.append((capture,no)))
    pane.grid(row=0,column=0)
    pane.loader.dispatch = lambda task: task()
    pane.set_side('a', a); pane.set_side('b', b)
    pane.compare(); drain(pane.loader)
    assert pane.result['a']['capture_id'] == 'cap-a'
    assert pane.result['b']['capture_id'] == 'cap-b'
    monkeypatch.setattr(comparison_view.filedialog, 'asksaveasfilename', lambda **kwargs: '')
    pane.export('html')
    assert calls == []
    pane.swap()
    assert pane.result is None
    assert pane.selection['a']['id'] == 'b'
    assert str(pane.exports[0]['state']) == 'disabled'
    pane.destroy()


def test_diagnostic_panel_default_off_preview_cancel_and_stale_response(desktop, monkeypatch):
    from desktop_gui.diagnostic_view import DiagnosticPane
    from desktop_gui import diagnostic_view
    pending=[];calls=[]
    response={'token':'test','digest':'hash','files':[{'name':'README.txt','content':'SAFE SNAPSHOT','size':13}], 'size':100,'omissions':{}}
    def fetch(path,method,body):
        calls.append(body)
        return response
    pane=DiagnosticPane(desktop,fetch,lambda *args:b'zip');pane.grid(row=0,column=0)
    pane.loader.dispatch=pending.append
    assert not pane.include_logs.get()
    pane.generate();pane.include_logs.set(True);pane.invalidate()
    pending.pop()();drain(pane.loader)
    assert pane.preview is None
    pane.generate();pending.pop()();drain(pane.loader)
    assert pane.preview['token']=='test'
    assert calls==[{'include_logs':False},{'include_logs':True}]
    assert 'SAFE SNAPSHOT' in pane.body.get('1.0','end')
    monkeypatch.setattr(diagnostic_view.filedialog,'asksaveasfilename',lambda **kwargs:'')
    pane.save()
    assert not pane.export_loader.waiting
    pane.include_logs.set(False);pane.invalidate()
    assert pane.preview is None and str(pane.save_btn['state'])=='disabled'
    pane.destroy()


@pytest.mark.parametrize('kind', ['diagnostic', 'comparison'])
def test_desktop_save_partial_write_preserves_old_target(desktop, monkeypatch, tmp_path, kind):
    """Fail after real bytes reach the destination stream, not before opening it."""
    import io
    from desktop_gui import diagnostic_view, comparison_view
    module = diagnostic_view if kind == 'diagnostic' else comparison_view
    target = tmp_path / ('saved.zip' if kind == 'diagnostic' else 'saved.html')
    target.write_bytes(b'previous complete document')
    payload = b'PK complete new document'
    if kind == 'diagnostic':
        pane = module.DiagnosticPane(desktop, lambda *a: None, lambda *a: payload)
        pane.loaded({'token': 'snapshot', 'digest': 'hash', 'files': [], 'size': len(payload), 'omissions': {}})
        save = pane.save
        enabled = lambda: str(pane.save_btn['state']) == 'normal' and pane.preview is not None
    else:
        pane = module.ComparisonPane(desktop, lambda *a: None, lambda *a: payload, lambda *a: None)
        pane.result = {'a': {'id': 'a'}, 'b': {'id': 'b'}, 'digest': 'hash'}
        save = lambda: pane.export('html')
        enabled = lambda: all(str(b['state']) == 'normal' for b in pane.exports) and pane.result is not None
    pane.export_loader.dispatch = lambda task: task()
    dialogs = []
    monkeypatch.setattr(module.filedialog, 'asksaveasfilename', lambda **kw: dialogs.append(kw) or str(target))
    real_open = io.open
    class BrokenWrite:
        def __init__(self, stream): self.stream = stream
        def __enter__(self): return self
        def __exit__(self, *args): self.stream.close()
        def write(self, data):
            self.stream.write(data[:2]); self.stream.flush()
            raise OSError('synthetic disk full')
        def __getattr__(self, name): return getattr(self.stream, name)
    def failing_open(file, mode='r', *args, **kwargs):
        stream = real_open(file, mode, *args, **kwargs)
        return BrokenWrite(stream) if mode == 'wb' else stream
    try:
        with monkeypatch.context() as patch:
            patch.setattr(io, 'open', failing_open)
            save(); drain(pane.export_loader)
        assert target.read_bytes() == b'previous complete document'
        assert list(tmp_path.iterdir()) == [target]
        assert enabled() and '保存失败' in pane.message.cget('text')
        assert dialogs[0]['confirmoverwrite'] is True
        save(); drain(pane.export_loader)
        assert target.read_bytes() == payload
        assert enabled() and list(tmp_path.iterdir()) == [target]
    finally:
        pane.destroy()


@pytest.fixture
def diagnostic_save(desktop, monkeypatch, tmp_path):
    from desktop_gui import diagnostic_view
    desktop.show_page('settings')
    state = SimpleNamespace(pane=desktop.diagnostic_view, requests=[], outcomes=[],
                            target=tmp_path / 'diagnostic.zip', dialogs=[])
    state.snapshot = {'token': 'frozen-token', 'digest': 'frozen-digest',
                      'files': [{'name': 'README.txt', 'content': 'FROZEN', 'size': 6}],
                      'size': 16, 'omissions': {}}
    def download(body):
        state.requests.append(dict(body))
        outcome = state.outcomes.pop(0)
        if isinstance(outcome, Exception): raise outcome
        return outcome
    state.pane.loader.fetch = lambda body: state.snapshot
    state.pane.loader.dispatch = lambda task: task()
    state.pane.export_loader.fetch = download
    state.pane.export_loader.dispatch = lambda task: task()
    state.pane.loaded(state.snapshot)
    monkeypatch.setattr(diagnostic_view.filedialog, 'asksaveasfilename',
                        lambda **kw: state.dialogs.append(kw) or str(state.target))
    return state


@pytest.mark.parametrize('status', [409, 410, 500])
def test_diagnostic_save_status_and_exact_snapshot_retry(diagnostic_save, status):
    from desktop_gui.main import ApiError
    state = diagnostic_save; pane = state.pane
    state.outcomes.append(ApiError('synthetic export failure', status=status))
    pane.save(); drain(pane.export_loader)
    assert state.requests == [{'token': 'frozen-token', 'digest': 'frozen-digest'}]
    assert not state.target.exists() and '保存失败' in pane.message.cget('text')
    if status in (409, 410):
        assert pane.preview is None and str(pane.save_btn['state']) == 'disabled'
        pane.save()
        assert len(state.requests) == len(state.dialogs) == 1
    else:
        assert pane.preview is state.snapshot and str(pane.save_btn['state']) == 'normal'
        state.outcomes.append(b'PK frozen snapshot')
        pane.save(); drain(pane.export_loader)
        assert state.requests == [{'token': 'frozen-token', 'digest': 'frozen-digest'}] * 2
        assert state.target.read_bytes() == b'PK frozen snapshot'


def test_diagnostic_rejected_preview_cannot_save_previous_snapshot(diagnostic_save):
    from desktop_gui.main import ApiError
    state = diagnostic_save; pane = state.pane
    def rejected(body): raise ApiError('synthetic preview failure', status=500)
    pane.loader.fetch = rejected
    pane.generate(); drain(pane.loader)
    assert pane.preview is None and str(pane.save_btn['state']) == 'disabled'
    assert '生成失败' in pane.message.cget('text')
    pane.save()
    assert state.requests == state.dialogs == [] and not state.target.exists()


@pytest.mark.parametrize('action', ['toggle', 'regenerate', 'leave', 'destroy'])
def test_diagnostic_pending_download_never_saves_after_invalidation(desktop, diagnostic_save, action):
    state = diagnostic_save; pane = state.pane; jobs = []
    state.target.write_bytes(b'previous saved snapshot')
    state.outcomes.append(b'PK stale snapshot')
    pane.export_loader.dispatch = jobs.append
    pane.save()
    if action == 'toggle':
        pane.include_logs.set(True); pane.invalidate()
    elif action == 'regenerate':
        pane.generate(); drain(pane.loader)
    elif action == 'leave':
        desktop.show_page('kb')
    else:
        pane.destroy()
    jobs.pop()(); drain(pane.export_loader)
    assert state.target.read_bytes() == b'previous saved snapshot'
    assert list(state.target.parent.iterdir()) == [state.target]


@pytest.mark.parametrize('phase', ['create', 'open', 'short_write', 'flush', 'fsync', 'close', 'replace'])
@pytest.mark.parametrize('existing', [False, True])
def test_atomic_save_failure_preserves_destination_and_cleans_temp(tmp_path, monkeypatch, phase, existing):
    import io
    from desktop_gui import atomic_save as module
    target = tmp_path / 'document.zip'
    if existing: target.write_bytes(b'previous complete document')
    real_open = io.open
    def fail(*args, **kwargs): raise OSError('synthetic ' + phase)
    class StreamFailure:
        def __init__(self, stream): self.stream = stream
        def __enter__(self): return self
        def __exit__(self, *args):
            self.stream.close()
            if phase == 'close': fail()
        def write(self, data):
            if phase == 'short_write': return self.stream.write(data[:2])
            return self.stream.write(data)
        def flush(self):
            if phase == 'flush': fail()
            self.stream.flush()
        def fileno(self): return self.stream.fileno()
    def wrapped_open(file, mode='r', *args, **kwargs):
        if phase == 'open' and mode == 'wb': fail()
        stream = real_open(file, mode, *args, **kwargs)
        return StreamFailure(stream) if mode == 'wb' else stream
    with monkeypatch.context() as patch:
        patch.setattr(io, 'open', wrapped_open)
        if phase == 'create': patch.setattr(module.tempfile, 'mkstemp', fail)
        if phase == 'fsync': patch.setattr(module.os, 'fsync', fail)
        if phase == 'replace':
            def reject_replace(source, destination):
                assert Path(source).parent == target.parent
                assert Path(source).read_bytes() == b'PK complete document'
                assert Path(destination) == target
                fail()
            patch.setattr(module.os, 'replace', reject_replace)
        with pytest.raises(OSError): module.atomic_save(target, b'PK complete document')
    assert list(tmp_path.iterdir()) == ([target] if existing else [])
    if existing: assert target.read_bytes() == b'previous complete document'
    module.atomic_save(target, b'PK retry complete document')
    assert target.read_bytes() == b'PK retry complete document'
    assert list(tmp_path.iterdir()) == [target]


def test_diagnostic_write_failure_retries_same_token(diagnostic_save, monkeypatch):
    from desktop_gui import atomic_save as module
    state = diagnostic_save; pane = state.pane
    state.target.write_bytes(b'previous complete snapshot')
    state.outcomes.extend([b'PK same snapshot'] * 2)
    def failed(*args): raise OSError('synthetic replacement failure')
    with monkeypatch.context() as patch:
        patch.setattr(module.os, 'replace', failed)
        pane.save(); drain(pane.export_loader)
    assert state.target.read_bytes() == b'previous complete snapshot'
    assert pane.preview is state.snapshot and str(pane.save_btn['state']) == 'normal'
    pane.save(); drain(pane.export_loader)
    assert state.requests == [{'token': 'frozen-token', 'digest': 'frozen-digest'}] * 2
    assert state.target.read_bytes() == b'PK same snapshot'


def test_comparison_export_deleted_report_invalidates_result(desktop,monkeypatch,tmp_path):
    from desktop_gui.comparison_view import ComparisonPane
    from desktop_gui import comparison_view
    from desktop_gui.main import ApiError
    from test_report_comparison import report
    from app.report_comparison import compare,digest,text_lines
    a,b=report(),report('b');result=compare(a,b)
    result.update(digest=digest(result),text_lines=text_lines(result))
    def download(*args):raise ApiError('报告不存在或已删除，请重新选择。',status=404)
    pane=ComparisonPane(desktop,lambda *args:result,download,lambda *args:None)
    pane.grid(row=0,column=0);pane.set_side('a',a);pane.set_side('b',b);pane.loaded(result)
    pane.export_loader.dispatch=lambda task:task()
    monkeypatch.setattr(comparison_view.filedialog,'asksaveasfilename',lambda **kw:str(tmp_path/'out.html'))
    pane.export('html');drain(pane.export_loader)
    assert pane.result is None
    assert str(pane.exports[0]['state'])=='disabled'
    assert not (tmp_path/'out.html').exists()
    pane.destroy()


def widgets(parent):
    for widget in parent.winfo_children():
        yield widget
        yield from widgets(widget)


@pytest.mark.parametrize('mode', ['rules', 'ai_direct'])
def test_legacy_coverage_text_does_not_imply_zero(mode):
    from desktop_gui.main import report_coverage_text
    text = report_coverage_text({'analysis_mode': mode, 'coverage': {'mode': mode}})
    assert '未记录' in text
    assert '共 0' not in text
    assert 'error 0' not in text


@pytest.mark.parametrize('panel', [None, {
    'metrics': [{'label': '全量截断比例', 'value': '0.00%'},
                {'label': '分析范围', 'value': 'AI 摘要抽样：200 / 300 帧'}],
    'notices': ['无法确认双向完整性', '未命中规则不等于网络健康'],
}])
def test_report_quality_panel_and_untrusted_filename(desktop, panel):
    app = desktop
    app.render_report({'id': 'A', 'name': 'benign-dns.pcap'}, {
        'id': 'R', 'capture_name': 'benign-dns.pcap', 'findings': [], 'quality_overview': panel})
    labels = []
    for widget in widgets(app.report_content):
        if 'text' in widget.keys():
            labels.append(str(widget.cget('text')))
    text = '\n'.join(labels)
    assert '抓包质量概览' in text
    assert '不等于网络健康' in text
    assert '合成测试负样本' not in text
    if panel:
        assert '0.00%' in text and '200 / 300' in text
    else:
        assert '未记录' in text


def test_desktop_import_state_and_busy_recovery(desktop):
    app = desktop
    app._set_drop_zone_enabled(True)
    assert app.drop_zone.cget('height') == 138
    app._select_capture({'id': 'A', 'name': 'A.pcap', 'frame_count': 12})
    assert app.drop_zone.cget('height') == 76
    assert '切换' in app.drop_title.cget('text')
    app._set_busy(True)
    assert str(app.report_progress.cget('mode')) == 'indeterminate'
    app._update_elapsed()
    app._set_busy(False)
    assert str(app.report_progress.cget('mode')) == 'determinate'
    assert app.stage_label.cget('text') == '待诊断'
    assert str(app.analyze_btn.cget('state')) == 'normal'


def test_evidence_and_article_buttons_open_correct_context(desktop):
    import tkinter as tk
    app = desktop
    capture = {'id': 'A', 'name': '原始抓包.pcap', 'frame_count': 12}
    app.render_report(capture, {'id': 'report-A', 'findings': []})
    section = tk.Frame(app.report_content)
    section.grid(row=30, column=0)
    app._add_finding_card(section, {'title': 'DNS 超时', 'evidence_frames': [12], 'kb_ids': ['dns']}, '#aaaaaa')
    buttons = [w for w in widgets(app.report_content) if isinstance(w, tk.Button)]
    app.capture = {'id': 'B', 'name': '另一份抓包.pcap'}
    next(b for b in buttons if b.cget('text') == '12').invoke()
    drain(app.evidence_view.loader)
    assert '/captures/A/frames/12/detail' in app.evidence_view.path
    assert '原始抓包' in app.evidence_view.title.cget('text')
    assert 'Port: 443' in app.evidence_view.body.get('1.0', 'end')
    article = next(b for b in buttons if b.cget('text') == 'dns')
    assert not article.master.winfo_manager()
    next(b for b in buttons if b.cget('text') == '展开知识库（1 篇）').invoke()
    assert article.master.winfo_manager()
    article.invoke()
    drain(app.knowledge_view.list_loader); drain(app.knowledge_view.body_loader)
    assert app._current_page == 'kb'
    assert '审核提示' in app.knowledge_view.body.get('1.0', 'end')
    app.knowledge_view.query.set('不存在')
    assert app.knowledge_view.listbox.size() == 0
    app.knowledge_view.query.set('超时')
    assert app.knowledge_view.listbox.size() == 1


def test_small_window_has_scrollable_settings_and_readers(desktop):
    import tkinter as tk
    app = desktop
    app.geometry('1286x648')
    for page in ('report', 'kb', 'settings', 'evidence'):
        app.show_page(page)
        app.update_idletasks()
    labels = [str(w.cget('text')) for w in widgets(app.pages['settings']) if isinstance(w, tk.Label)]
    assert any('留空保留' in text for text in labels)
    canvases = [w for w in widgets(app.pages['settings']) if isinstance(w, tk.Canvas)]
    assert canvases and canvases[0].cget('yscrollcommand')
    assert app.knowledge_view.body.cget('state') == 'disabled'
    assert app.evidence_view.body.cget('state') == 'disabled'


def test_inspection_requests_allow_decoder_deadline(desktop):
    desktop._test_requests.clear()
    desktop.evidence_view.loader.fetch('/api/captures/demo/frames/1/detail')
    desktop.dependency_loader.fetch('/api/diagnostics/dependencies')
    assert len(desktop._test_requests) == 2
    assert all(kwargs.get('timeout', 15) > 60 for _, kwargs in desktop._test_requests)


def test_return_to_report_resumes_narrative_with_current_generation(desktop, monkeypatch):
    calls = []
    app = desktop
    monkeypatch.setattr(app, '_poll_report_narrative', lambda *args, **kwargs: calls.append((args, kwargs)))
    capture = {'id': 'A', 'name': 'A.pcap'}
    app.render_report(capture, {'id': 'RA', 'capture_id': 'A', 'narrative': ''})
    app.open_evidence(capture, 12)
    app.show_page('report')
    assert calls and calls[-1][0][:2] == ('RA', capture)
    assert calls[-1][1]['generation'] == app._report_generation
    calls.clear()
    app.show_page('kb')
    app.report['narrative'] = 'finished'
    app.show_page('report')
    assert not calls


def test_external_sources_do_not_count_as_windows_adapters(monkeypatch):
    service = settings_api.tshark_service
    monkeypatch.setattr(settings_api.sys, 'platform', 'win32')
    monkeypatch.setattr(settings_api, 'load_settings', lambda: {})
    monkeypatch.setattr(service, 'resolve_tshark', lambda _: 'fake.exe')
    monkeypatch.setattr(service.subprocess, 'run', lambda *a, **k: SimpleNamespace(
        returncode=0, stdout='1. sshdump (SSH remote capture)\n2. randpkt (Random packet generator)\n', stderr=''))
    result = settings_api.dependencies()
    assert result['capture']['status'] != 'ready'
    assert result['capture']['count'] == 0


def test_multi_file_selection_creates_queue_without_analysis(desktop, tmp_path, monkeypatch):
    from desktop_gui import main as gui
    a, b = tmp_path / 'a.pcap', tmp_path / 'b.pcapng'
    a.write_bytes(b'fixture'); b.write_bytes(b'fixture')
    monkeypatch.setattr(gui.filedialog, 'askopenfilenames', lambda **kwargs: (str(a), str(b)))
    assert hasattr(desktop, 'import_queue'), 'Missing queue controller'
    desktop.import_queue.loader.dispatch = lambda task: None
    desktop.choose_capture()
    assert len(desktop.import_queue.tasks) == 2
    assert desktop._current_page == 'imports'
    assert desktop.import_queue.active.path == a
    assert desktop.busy
    assert len(desktop.queue_view.tree.get_children()) == 2
    assert not any('/analyze' in path for path, _ in desktop._test_requests)


def test_multiple_drop_keeps_invalid_file_as_row_and_imports_valid(desktop, tmp_path):
    from types import SimpleNamespace
    bad, good = tmp_path / 'notes.txt', tmp_path / 'trace with space.pcap'
    bad.write_text('fixture'); good.write_bytes(b'fixture')
    assert hasattr(desktop, 'import_queue'), 'Missing queue controller'
    desktop.import_queue.loader.dispatch = lambda task: None
    desktop._on_capture_drop(SimpleNamespace(data=f'{{{bad}}} {{{good}}}'))
    assert [task.state for task in desktop.import_queue.tasks] == ['invalid', 'submitting']
    desktop.import_queue.pause()
    assert desktop.import_queue.active.path == good
    assert '暂停' in desktop.queue_view.summary.cget('text')


def test_close_with_pending_queue_can_be_declined(desktop, tmp_path, monkeypatch):
    from desktop_gui import main as gui
    path = tmp_path / 'a.pcap'; path.write_bytes(b'fixture')
    assert hasattr(desktop, 'import_queue'), 'Missing queue controller'
    desktop.import_queue.loader.dispatch = lambda task: None
    desktop.import_queue.add([path])
    monkeypatch.setattr(gui.messagebox, 'askyesno', lambda *a, **kw: False)
    desktop.close()
    assert desktop.winfo_exists() and not desktop.import_queue.closed
    desktop.import_queue.close()


def test_ready_queue_opens_browser_while_next_file_parses(desktop):
    from desktop_gui.import_queue import ImportTask
    from desktop_gui.import_queue_view import MINT
    view = desktop.browse_view
    view.list_loader.dispatch = lambda task: task()
    cap = dict(id='first', name='office.pcap', frame_count=80697, status='ready')
    done = ImportTask(Path(cap['name']), capture=cap, capture_id=cap['id'], frames=80697, state='ready')
    pending = ImportTask(Path('second.pcap'), state='importing')
    q = desktop.import_queue
    q.tasks = [done, pending]
    q.active = pending
    desktop._queue_changed()
    desktop._queue_ready(cap)
    pane = desktop.queue_view
    assert pane.open_btn['bg'] == MINT and '80,697' in pane.notice['text']
    assert pane.diagnose_btn['state'] == 'disabled'
    pane.open_btn.invoke()
    assert desktop._current_page == 'browse'
    assert view.capture == cap and desktop.capture is None
    assert view.diagnose_btn['state'] == 'disabled'
    assert not any('/analyze' in path for path, _ in desktop._test_requests)
    q.active = None
    pending.state = 'failed'
    desktop.show_page('imports')
    pane.tree.selection_set(pending.id)
    desktop._queue_changed()
    assert pane.open_btn['bg'] != MINT and pane.open_btn['state'] == 'disabled'
    assert pane.retry_btn['state'] == 'normal'
    pane.tree.selection_set(done.id)
    desktop._queue_changed()
    pane.diagnose_btn.invoke()
    assert desktop._current_page == 'report' and desktop.capture == cap
    desktop._forget_queued_capture(cap['id'])
    assert pane.open_btn['state'] == 'disabled'


def test_browser_ignores_outdated_pages_and_preserves_stream_zero(desktop):
    from desktop_gui.browse_view import PAGE_SIZE
    pane = desktop.browse_view
    jobs, paths = [], []
    caps = [dict(id=k, name='same.pcap', frame_count=501, first_ts=10, status='ready') for k in ('one', 'two')]
    def fetch(path):
        paths.append(path)
        number = 1 if '/one/' in path else 2
        return {'total': 501, 'frames': [dict(no=number, ts=11, proto='DNS', analysis=['udp', 'capture_length_checked'],
                                               stream=0, src='2001:db8::1', sport=53, dst='192.0.2.1', length=75)]}
    pane.list_loader.dispatch = jobs.append
    pane.list_loader.fetch = fetch
    pane.extra_loader.dispatch = lambda task: task()
    desktop._set_captures(caps)
    desktop._browse(caps[0])
    pane.open(caps[1])
    jobs[1]()
    jobs[0]()
    drain(pane.list_loader)
    desktop.update()
    assert list(pane.frames) == ['2']
    assert '[2001:db8::1]:53' in pane.info.get('1.0', 'end')
    assert pane.follow_buttons['tcp']['state'] == 'disabled'
    pane.follow_current()
    assert desktop._test_requests[-1][0] == '/api/captures/two/follow/0?proto=udp'
    pane.next.invoke()
    jobs[-1]()
    assert f'offset={PAGE_SIZE}' in paths[-1]
    pane.apply('port==53 && proto==udp')
    jobs[-1]()
    assert 'offset=0' in paths[-1] and 'port%3D%3D53+%26%26+proto%3D%3Dudp' in paths[-1]
    desktop._set_captures([])
    drain(pane.list_loader)
    assert not pane.frames and pane.capture is None and pane.row is None


def test_browser_distinguishes_metadata_from_warnings():
    from desktop_gui.browse_view import anomaly
    assert not anomaly({'analysis': ['tcp', 'syn', 'capture_length_checked', 'ack_rtt=0.001']})
    assert not anomaly({'analysis': ['dns_rcode=0', 'http_code=200']})
    for tag in ('retransmission', 'reset', 'out_of_order', 'tls_alert=20', 'dns_rcode=3', 'http_code=503'):
        assert anomaly({'analysis': ['capture_length_checked', tag]})


def test_kb_full_search_and_clear_while_pending(desktop, monkeypatch):
    from urllib.parse import parse_qs, urlsplit
    from app import settings
    folder = str(Path(__file__).resolve().parents[2] / "docs/kb")
    monkeypatch.setattr(settings, "load_settings", lambda: {"kb_dir": folder})
    pane = desktop.knowledge_view
    pane._articles_loaded(settings_api.kb_articles())
    pane.search_loader.fetch = lambda url: settings_api.kb_articles(**{
        k: v[0] for k, v in parse_qs(urlsplit(url).query).items()})
    pane.body_loader.fetch = lambda url: settings_api.kb_article(url.split('/')[-1])

    def search(text):
        pane.query.set(text)
        pane.after_cancel(pane.search_timer)
        pane._search()

    search("HTTP 403")
    drain(pane.search_loader)
    drain(pane.body_loader)
    assert pane.article_id == "http-access-denied"
    assert "cross-zone-unreachable" in [a["id"] for a in pane.filtered]
    assert "401" in pane.body.get("1.0", "end")
    assert "人工排查专题" in pane.title.cget("text")
    assert "待人工审核" in pane.title.cget("text")
    search("S18")
    drain(pane.search_loader)
    drain(pane.body_loader)
    assert pane.filtered[0]["id"] == "tcp-connect-timeout"
    search("无线掉线")
    pane.query.set("")
    drain(pane.search_loader)
    assert len(pane.filtered) == len(pane.articles)
