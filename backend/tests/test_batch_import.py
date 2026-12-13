"""Batch import contracts: real queue state and isolated SQLite, no cloud or driver."""
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from app import db, imports
from app.api import captures


def test_import_request_key_reuses_record_after_response_loss(tmp_path, monkeypatch):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    jobs = []
    class HeldThread:
        def __init__(self, target, args, **kwargs): self.job = lambda: target(*args)
        def start(self): jobs.append(self.job)
    monkeypatch.setattr(imports.threading, 'Thread', HeldThread)
    monkeypatch.setattr(captures, '_tshark_or_503', lambda: 'fake')
    key = uuid4().hex
    body = captures.ImportBody(path=str(path), request_id=key)
    first = captures.import_capture(body)['capture_id']
    second = captures.import_capture(body)['capture_id']
    assert first == second == key
    assert len(jobs) == 1
    assert len(db.query('SELECT id FROM captures WHERE id=?', (key,))) == 1


def test_request_key_cannot_be_reused_for_another_file(tmp_path, monkeypatch):
    from fastapi import HTTPException
    a, b = tmp_path / 'a.pcap', tmp_path / 'b.pcap'
    a.write_bytes(b'fixture'); b.write_bytes(b'fixture')
    monkeypatch.setattr(imports.threading.Thread, 'start', lambda self: None)
    monkeypatch.setattr(captures, '_tshark_or_503', lambda: 'fake')
    key = uuid4().hex
    captures.import_capture(captures.ImportBody(path=str(a), request_id=key))
    with pytest.raises(HTTPException) as error:
        captures.import_capture(captures.ImportBody(path=str(b), request_id=key))
    assert error.value.status_code == 409


def test_failed_retry_reuses_capture_and_removes_partial_frames(tmp_path, monkeypatch):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    capture_id = imports.create_capture(str(path))
    db.execute("UPDATE captures SET status='error',frame_count=3,error='bad' WHERE id=?", (capture_id,))
    db.execute('INSERT INTO frames(capture_id,no) VALUES (?,1)', (capture_id,))
    jobs = []
    monkeypatch.setattr(imports.threading.Thread, 'start', lambda self: jobs.append(self))
    monkeypatch.setattr(captures, '_tshark_or_503', lambda: 'fake')
    assert hasattr(captures, 'retry_import'), 'Missing safe retry endpoint'
    first = captures.retry_import(capture_id)
    second = captures.retry_import(capture_id)
    assert first['capture_id'] == second['capture_id'] == capture_id
    assert len(jobs) == 1
    assert db.query_one('SELECT status,frame_count FROM captures WHERE id=?', (capture_id,))['status'] == 'importing'
    assert db.query('SELECT no FROM frames WHERE capture_id=?', (capture_id,)) == []


class Scheduler:
    def __init__(self): self.tasks = {}; self.next = 0
    def after(self, delay, cb):
        self.next += 1; self.tasks[self.next] = cb; return self.next
    def after_cancel(self, token): self.tasks.pop(token, None)
    def tick(self):
        tasks, self.tasks = self.tasks, {}
        for cb in tasks.values(): cb()


def make_queue(request, capabilities=True):
    import importlib.util
    assert importlib.util.find_spec('desktop_gui.import_queue'), 'Batch queue module is not implemented'
    from desktop_gui.import_queue import ImportQueue
    owner, completed = Scheduler(), []
    def transport(path, method='GET', body=None, **kwargs):
        if path == '/api/import-capabilities':
            return {'idempotent_import': capabilities, 'retry_import': capabilities}
        return request(path, method, body, **kwargs)
    queue = ImportQueue(owner, transport, on_change=lambda: None, on_ready=completed.append,
                        dispatch=lambda task: task())
    return queue, owner, completed


def drive(owner, until, limit=30):
    for _ in range(limit):
        if until(): return
        owner.tick()
    assert until(), 'queue did not reach expected state'


def test_queue_failure_does_not_block_next_file_or_call_analysis(tmp_path):
    paths = [tmp_path / name for name in ('bad.pcap', 'good.pcap')]
    for path in paths: path.write_bytes(b'fixture')
    registered, calls = {}, []
    def request(path, method='GET', body=None, **kwargs):
        calls.append((method, path))
        if method == 'POST':
            assert path == '/api/captures/import'
            registered[body['request_id']] = body['path']
            return {'capture_id': body['request_id']}
        key = path.rsplit('/', 1)[-1]
        bad = registered[key].endswith('bad.pcap')
        return {'id': key, 'name': Path(registered[key]).name, 'status': 'error' if bad else 'ready',
                'frame_count': 0 if bad else 12, 'error': 'invalid capture' if bad else None}
    queue, owner, completed = make_queue(request)
    queue.add(paths)
    drive(owner, lambda: len(completed) == 1)
    assert [t.state for t in queue.tasks] == ['failed', 'ready']
    assert completed[0]['name'] == 'good.pcap'
    assert all('/analyze' not in path for _, path in calls)


def test_pause_finishes_active_but_does_not_start_next_and_deduplicates(tmp_path):
    paths = [tmp_path / name for name in ('a.pcap', 'b.pcap')]
    for path in paths: path.write_bytes(b'fixture')
    submitted = []
    def request(path, method='GET', body=None, **kwargs):
        if method == 'POST':
            submitted.append(body['request_id']); return {'capture_id': body['request_id']}
        return {'id': path.rsplit('/', 1)[-1], 'status': 'ready', 'frame_count': 1}
    queue, owner, completed = make_queue(request)
    queue.add(paths + [paths[0]])
    queue.pause()
    drive(owner, lambda: len(completed) == 1)
    for _ in range(5): owner.tick()
    assert len(queue.tasks) == 2 and len(submitted) == 1
    queue.resume()
    drive(owner, lambda: len(completed) == 2)


def test_unknown_submit_retry_uses_same_key_and_pauses_following(tmp_path):
    a, b = tmp_path / 'a.pcap', tmp_path / 'b.pcap'
    a.write_bytes(b'fixture'); b.write_bytes(b'fixture')
    keys = []
    def request(path, method='GET', body=None, **kwargs):
        if method == 'POST':
            keys.append(body['request_id'])
            if len(keys) == 1: raise TimeoutError('response lost')
            return {'capture_id': body['request_id']}
        return {'id': path.rsplit('/', 1)[-1], 'status': 'ready', 'frame_count': 2}
    queue, owner, completed = make_queue(request)
    queue.add([a, b])
    drive(owner, lambda: queue.tasks[0].state == 'uncertain')
    queue.resume()
    assert len(keys) == 1
    queue.retry(queue.tasks[0].id)
    drive(owner, lambda: len(completed) == 1)
    assert keys == [keys[0], keys[0]]
    assert queue.tasks[1].state == 'queued'


def test_closed_queue_never_runs_next_file(tmp_path):
    path = tmp_path / 'a.pcap'; path.write_bytes(b'fixture')
    queue, owner, completed = make_queue(lambda *a, **k: {'capture_id': 'ignored'})
    queue.add([path]); queue.close()
    for _ in range(5): owner.tick()
    assert completed == [] and queue.closed


def test_retry_refuses_to_modify_capture_with_existing_report(tmp_path, monkeypatch):
    from fastapi import HTTPException
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    key = imports.create_capture(str(path))
    report_id = uuid4().hex
    db.execute("UPDATE captures SET status='error',frame_count=1 WHERE id=?", (key,))
    db.execute('INSERT INTO frames(capture_id,no) VALUES (?,1)', (key,))
    db.execute('INSERT INTO reports(id,capture_id) VALUES (?,?)', (report_id, key))
    monkeypatch.setattr(captures, '_tshark_or_503', lambda: 'fake')
    with pytest.raises(HTTPException) as error:
        captures.retry_import(key)
    assert error.value.status_code == 409
    assert len(db.query('SELECT no FROM frames WHERE capture_id=?', (key,))) == 1
    assert db.query_one('SELECT status FROM captures WHERE id=?', (key,))['status'] == 'error'
    assert db.query_one('SELECT id FROM reports WHERE id=?', (report_id,))


def test_legacy_import_without_key_still_creates_separate_records(tmp_path, monkeypatch):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    monkeypatch.setattr(imports.threading.Thread, 'start', lambda self: None)
    a, b = imports.start_import(str(path)), imports.start_import(str(path))
    assert a != b


@pytest.mark.parametrize('key', ['../escape', 'abc', 'A' * 32, 'f' * 33])
def test_invalid_request_id_rejected_before_import(key):
    from pydantic import ValidationError
    with pytest.raises(ValidationError):
        captures.ImportBody(path='anything.pcap', request_id=key)


@pytest.mark.parametrize('remove_source', [False, True])
def test_poll_failure_retry_does_not_resubmit_import(tmp_path, remove_source):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    calls, count = [], 0
    def request(url, method='GET', body=None, **kwargs):
        nonlocal count
        calls.append((method, url))
        if method == 'POST': return {'capture_id': body['request_id']}
        count += 1
        if count == 1: raise TimeoutError('lost polling response')
        return {'id': url.rsplit('/', 1)[-1], 'status': 'ready', 'frame_count': 3}
    queue, owner, completed = make_queue(request)
    next_path = tmp_path / 'next.pcap'; next_path.write_bytes(b'fixture')
    queue.add([path, next_path])
    drive(owner, lambda: queue.tasks[0].state == 'uncertain')
    if remove_source:
        path.unlink()
    queue.retry(queue.tasks[0].id)
    drive(owner, lambda: bool(completed))
    assert sum(method == 'POST' for method, _ in calls) == 1
    queue.resume()
    drive(owner, lambda: len(completed) == 2)
    assert [task.state for task in queue.tasks] == ['ready', 'ready']
    queue.close()


def test_failed_capture_retry_uses_retry_endpoint_and_keeps_id(tmp_path):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    retries, posts = [], []
    def request(url, method='GET', body=None, **kwargs):
        if url.endswith('/retry-import'):
            retries.append(url); return {'capture_id': url.split('/')[-2]}
        if method == 'POST':
            posts.append(body['request_id']); return {'capture_id': body['request_id']}
        return {'id': url.rsplit('/', 1)[-1], 'status': 'ready' if retries else 'error', 'frame_count': 3, 'error': 'bad'}
    queue, owner, completed = make_queue(request)
    queue.add([path]); drive(owner, lambda: queue.tasks[0].state == 'failed')
    key = queue.tasks[0].capture_id
    queue.retry(queue.tasks[0].id)
    queue.retry(queue.tasks[0].id)
    drive(owner, lambda: bool(completed))
    assert posts == [key] and retries == [f'/api/captures/{key}/retry-import']


def test_concurrent_idempotent_submits_launch_only_one_import(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    key, launches = uuid4().hex, []
    barrier = threading.Barrier(2)
    monkeypatch.setattr(imports, '_launch_import', lambda *args: launches.append(args))
    def submit():
        barrier.wait(timeout=10)
        try:
            return imports.start_import(str(path), request_id=key)
        finally:
            conn = getattr(db._local, 'conn', None)
            if conn: conn.close(); del db._local.conn
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(submit) for _ in range(2)]
        assert [f.result(timeout=15) for f in futures] == [key, key]
    assert len(launches) == 1


def test_old_backend_is_blocked_before_import_submission(tmp_path):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    calls = []
    queue, owner, completed = make_queue(lambda *a, **k: calls.append(a), capabilities=False)
    queue.add([path])
    drive(owner, lambda: queue.tasks[0].state == 'uncertain')
    assert not calls
    assert '后端' in queue.tasks[0].message


def test_unexpected_capture_id_is_not_resubmitted(tmp_path):
    path = tmp_path / 'sample.pcap'; path.write_bytes(b'fixture')
    posts = []
    def request(url, method='GET', body=None, **kwargs):
        if method == 'POST':
            posts.append(body); return {'capture_id': 'unexpected-existing'}
        return {'id': 'unexpected-existing', 'status': 'ready', 'frame_count': 3}
    queue, owner, completed = make_queue(request)
    queue.add([path]); drive(owner, lambda: queue.tasks[0].state == 'uncertain')
    queue.retry(queue.tasks[0].id)
    drive(owner, lambda: bool(completed))
    assert len(posts) == 1


@pytest.mark.tshark
def test_real_decoder_failure_then_retry_keeps_identity_without_report(tmp_path, monkeypatch):
    import pcapcraft as pc
    path = tmp_path / 'repairable.pcap'
    path.write_bytes(b'generated invalid capture fixture')
    monkeypatch.setattr(imports, '_launch_import', lambda key, source: imports.import_sync(key, source))
    def request(url, method='GET', body=None, **kwargs):
        if url == '/api/import-capabilities': return captures.import_capabilities()
        if url == '/api/captures/import': return captures.import_capture(captures.ImportBody(**body))
        if url.endswith('/retry-import'): return captures.retry_import(url.split('/')[-2])
        assert method == 'GET' and url.startswith('/api/captures/')
        return captures.capture_meta(url.rsplit('/', 1)[-1])
    queue, owner, completed = make_queue(request)
    queue.add([path]); drive(owner, lambda: queue.tasks[0].state == 'failed')
    key = queue.tasks[0].capture_id
    packet = pc.eth_ip_udp('02:00:00:00:00:01', '192.0.2.1', '02:00:00:00:00:53',
                          '192.0.2.53', 53001, 53, pc.dns_message(1, 'example.test', False))
    pc.write_pcap(path, [(1.0, packet)])
    queue.retry(queue.tasks[0].id); drive(owner, lambda: bool(completed))
    assert completed[0]['id'] == key and completed[0]['frame_count'] == 1
    assert len(db.query('SELECT id FROM captures WHERE id=?', (key,))) == 1
    assert db.query('SELECT id FROM reports WHERE capture_id=?', (key,)) == []
