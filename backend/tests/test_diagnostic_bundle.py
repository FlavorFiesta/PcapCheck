"""Diagnostic privacy contracts; every runtime input lives in tmp_path."""
import asyncio
import hashlib
import importlib
import importlib.util
import io
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
import zipfile

import pytest


def test_sidecar_is_implemented():
    assert importlib.util.find_spec('app.diagnostic_bundle'), 'bounded bundle implementation missing'
    assert importlib.util.find_spec('app.safe_events'), 'safe event implementation missing'
    assert importlib.util.find_spec('app.api.diagnostics'), 'diagnostic routes missing'


@pytest.fixture
def bundle(monkeypatch):
    assert importlib.util.find_spec('app.diagnostic_bundle'), 'bounded bundle implementation missing'
    module = importlib.import_module('app.diagnostic_bundle')
    monkeypatch.setattr(module, 'collect_dependencies', lambda config: {
        'backend': 'ready', 'tshark': 'unavailable', 'tshark_version': None,
        'npcap': 'unknown', 'interface_count': None, 'capture_permission': 'not_tested'})
    return module


@pytest.fixture
def events():
    assert importlib.util.find_spec('app.safe_events'), 'safe event implementation missing'
    return importlib.import_module('app.safe_events')


def unpack(data):
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_fixed_files_secrets_manifest_and_frozen_export(bundle, tmp_path):
    secrets = ['secret-key-123', 'Bearer TOPSECRET', 'https://internal.example/private',
               '10.23.45.67', '2001:db8::123', r'Z:\synthetic-runtime\private-user\secret',
               'internal.example', '秘密🙂', 'password\nsecond-line']
    settings = {'llm': {'enabled': True, 'api_key': secrets[0], 'base_url': secrets[2],
                        'model': secrets[6]}, 'masking': {'enabled': True},
                'tshark_path': secrets[5], 'kb_dir': secrets[5], 'unknown': secrets}
    (tmp_path / 'settings.json').write_text(json.dumps(settings), encoding='utf-8')
    (tmp_path / 'desktop-gui-backend.log').write_text('\n'.join(secrets) + '\n', encoding='utf-8')
    for name in ['secret.pcap', 'private.db', 'private.db-wal', 'report.json']:
        (tmp_path / name).write_text('\n'.join(secrets), encoding='utf-8')
    service = bundle.BundleService(tmp_path)
    preview = service.preview(True)
    assert set(preview) == {'token', 'digest', 'files', 'size', 'omissions'}
    assert all(set(item) == {'name', 'content', 'size'} for item in preview['files'])
    frozen = service.export(preview['token'], preview['digest'])
    files = unpack(frozen)
    assert set(files) == {'README.txt', 'environment.json', 'dependencies.json',
                          'settings-summary.json', 'manifest.json', 'recent-events.json'}
    text = b''.join(files.values()).decode('utf-8')
    for secret in secrets:
        assert secret not in text
    assert json.loads(files['settings-summary.json']) == {
        'ai_enabled': True, 'api_key_configured': True, 'masking_enabled': True,
        'tshark_path_configured': True, 'kb_path_configured': True}
    assert len(frozen) == preview['size'] <= 1024 * 1024
    assert sum(map(len, files.values())) <= 1024 * 1024
    assert hashlib.sha256(frozen).hexdigest() == preview['digest']
    manifest = json.loads(files['manifest.json'])
    assert manifest['include_logs'] is True
    assert manifest['omissions'] == preview['omissions']
    assert {item['name'] for item in manifest['files']} == set(files) - {'manifest.json'}
    for item in manifest['files']:
        assert item['size'] == len(files[item['name']])
        assert item['sha256'] == hashlib.sha256(files[item['name']]).hexdigest()
    for item in preview['files']:
        assert files[item['name']] == item['content'].encode('utf-8')
        assert item['size'] == len(files[item['name']])
        assert '/' not in item['name'] and '\\' not in item['name'] and '..' not in item['name']
    (tmp_path / 'settings.json').write_text('{}', encoding='utf-8')
    (tmp_path / 'desktop-gui-backend.log').write_text('changed', encoding='utf-8')
    preview['files'][0]['content'] = 'client tamper'
    preview['omissions']['client'] = 'tamper'
    assert service.export(preview['token'], preview['digest']) == frozen


def test_no_logs_means_no_log_open(bundle, tmp_path, monkeypatch):
    original = bundle.read_runtime_file
    def guarded(root, name, *args, **kwargs):
        assert name == 'settings.json', 'log opened without explicit opt-in'
        return original(root, name, *args, **kwargs)
    monkeypatch.setattr(bundle, 'read_runtime_file', guarded)
    preview = bundle.BundleService(tmp_path).preview()
    assert 'recent-events.json' not in {item['name'] for item in preview['files']}
    assert preview['omissions']['logs'] == 'not_requested'


def test_exact_known_events_drop_unknown_and_alias_addresses(events):
    known = b'2026-10-25 12:34:56,123 INFO pcapcheck: PcapCheck backend ready\n'
    access = b'INFO:     10.23.45.67:3210 - "GET /api/reports/private-id?token=TOPSECRET HTTP/1.1" 200 OK\n'
    data = known + access + access + b'Traceback SECRET\n' + known.rstrip() + b' SECRET\n'
    result, counts = events.parse_tail(data)
    assert [item['code'] for item in result] == ['BACKEND_STARTED', 'HTTP_REQUEST', 'HTTP_REQUEST']
    assert result[1]['fields'] == {'method': 'GET', 'route': 'reports', 'status': 200,
                                   'address': '地址-1'}
    assert result[2]['fields']['address'] == '地址-1'
    assert counts['unknown_lines'] == 2
    assert all(secret not in json.dumps(result) for secret in ['10.23.45.67', 'TOPSECRET', 'private-id'])
    assert events.parse_tail(b'INFO:     evil.example:123 - "GET /api/reports/x HTTP/1.1" 200 OK\n')[0] == []


def test_structured_interface_rejects_extra_fields_and_invalid_values(events):
    line = events.encode_event('PARSE_FAILED', timestamp='2026-10-25T12:34:56Z',
                               level='ERROR', stage='decode')
    result, _ = events.parse_tail((line + '\n').encode())
    assert result[0]['fields'] == {'stage': 'decode'}
    for fields in ({'secret': 'TOPSECRET'}, {'stage': 'TOPSECRET'}, {'stage': ['decode']}):
        with pytest.raises(ValueError):
            events.encode_event('PARSE_FAILED', timestamp='2026-10-25T12:34:56Z', level='ERROR', **fields)
    for code in ('BACKEND_STOPPED', 'INTERFACE_ENUMERATION_FAILED'):
        line = events.encode_event(code, timestamp='2026-10-25T12:34:56Z', level='INFO')
        assert events.parse_tail((line + '\n').encode())[0][0]['code'] == code


def test_ipv6_aliases_and_rejected_event_shapes(events):
    lines = [events.encode_event('HTTP_REQUEST', timestamp='2026-10-25T12:34:56Z',
              level='INFO', method='POST', route='captures', status=201, address=address)
             for address in ['2001:db8::123', '2001:0db8:0:0:0:0:0:123', '10.23.45.67']]
    parsed, _ = events.parse_tail(('\n'.join(lines) + '\n').encode())
    assert [event['fields']['address'] for event in parsed] == ['地址-1', '地址-1', '地址-2']
    for secret in ['2001:db8', '10.23.45.67']:
        assert secret not in json.dumps(parsed)
    raw = json.loads(lines[0].split(' ', 1)[1])
    for corrupted in [dict(raw, extra='SECRET'), dict(raw, fields={'method': 'SECRET'}),
                      dict(raw, time='2026-99-99T99:99:99Z'), dict(raw, code=['SECRET'])]:
        result, counts = events.parse_tail(('PCAPCHECK_SAFE_EVENT ' + json.dumps(corrupted) + '\n').encode())
        assert result == [] and counts['unknown_lines'] == 1
    result, _ = events.parse_tail(b'INFO:     Application shutdown complete.\n')
    assert result[0]['code'] == 'BACKEND_STOPPED'


def test_log_line_and_tail_bounds(bundle, events, tmp_path):
    known = b'2026-10-25 12:34:56,123 INFO pcapcheck: PcapCheck backend ready\n'
    data = b'x' * 4097 + b'\n\xff\n' + known + b'incomplete'
    result, counts = events.parse_tail(data)
    assert len(result) == 1
    assert counts['overlong_lines'] == 1
    assert counts['undecodable_lines'] == 1
    assert counts['incomplete_lines'] == 1
    result, counts = events.parse_tail(known * 2001)
    assert len(result) == 2000 and counts['line_limit'] == 1
    (tmp_path / 'desktop-gui-backend.log').write_bytes(b'x' * (300 * 1024) + b'\n' + known)
    preview = bundle.BundleService(tmp_path).preview(True)
    assert preview['omissions']['tail_bytes'] > 0
    assert preview['omissions']['incomplete_lines'] == 1
    recent = next(item for item in preview['files'] if item['name'] == 'recent-events.json')
    assert len(json.loads(recent['content'])['events']) == 1


def test_missing_and_linked_logs_are_omitted(bundle, tmp_path):
    preview = bundle.BundleService(tmp_path).preview(True)
    assert preview['omissions']['logs'] == 'missing'
    outside = tmp_path / 'outside'
    outside.mkdir()
    secret = outside / 'secret.log'
    secret.write_text('TOPSECRET', encoding='utf-8')
    runtime = tmp_path / 'runtime'
    runtime.mkdir()
    try:
        (runtime / 'desktop-gui-backend.log').symlink_to(secret)
    except OSError:
        pytest.skip('OS does not grant symlink creation privilege')
    preview = bundle.BundleService(runtime).preview(True)
    assert preview['omissions']['logs'] == 'unsafe_path'
    assert 'TOPSECRET' not in json.dumps(preview)
    (runtime / 'desktop-gui-backend.log').unlink()
    alias = tmp_path / 'linked-runtime'
    alias.symlink_to(outside, target_is_directory=True)
    assert bundle.BundleService(alias).preview(True)['omissions']['logs'] == 'unsafe_path'


def test_cache_capacity_expiration_mismatch_restart_and_concurrency(bundle, tmp_path):
    now = [0.0]
    service = bundle.BundleService(tmp_path, clock=lambda: now[0])
    def create(_):
        try:
            return service.preview()
        except bundle.BundleError as error:
            return error.status
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(create, range(12)))
    previews = [result for result in results if isinstance(result, dict)]
    assert len(previews) == 8
    assert results.count(429) == 4
    first = previews[0]
    for token, digest, status in [(first['token'], '0' * 64, 409), ('missing', first['digest'], 410)]:
        with pytest.raises(bundle.BundleError) as caught:
            service.export(token, digest)
        assert caught.value.status == status
    assert len({item['token'] for item in previews}) == 8
    now[0] = 599.9
    assert service.export(first['token'], first['digest'])
    now[0] = 600
    with pytest.raises(bundle.BundleError) as caught:
        service.export(first['token'], first['digest'])
    assert caught.value.status == 410
    assert service.preview()
    with pytest.raises(bundle.BundleError) as caught:
        bundle.BundleService(tmp_path).export(first['token'], first['digest'])
    assert caught.value.status == 410


def test_actual_routes_strict_bodies_and_no_store(bundle, tmp_path, monkeypatch):
    assert importlib.util.find_spec('app.api.diagnostics'), 'diagnostic routes missing'
    api = importlib.import_module('app.api.diagnostics')
    from pydantic import ValidationError
    monkeypatch.setattr(api, 'service', bundle.BundleService(tmp_path))
    for payload in ({'include_logs': 'false'}, {'include_logs': 0}, {'include_logs': None},
                    {'path': 'private'}, {'include_logs': False, 'files': []}):
        with pytest.raises(ValidationError):
            api.PreviewBody.model_validate(payload)
    preview_response = api.preview_bundle(api.PreviewBody())
    assert preview_response.headers['cache-control'] == 'no-store'
    preview = json.loads(preview_response.body)
    body = api.ExportBody(token=preview['token'], digest=preview['digest'])
    exported = api.export_bundle(body)
    assert exported.headers['cache-control'] == 'no-store'
    assert exported.media_type == 'application/zip'
    assert exported.body == api.service.export(body.token, body.digest)
    assert exported.headers['content-disposition'].endswith('"diagnostic-bundle.zip"')
    for payload in ({'token': 1, 'digest': '0' * 64}, {'token': 'x', 'digest': 'bad'},
                    {'token': 'x', 'digest': '0' * 64, 'content': 'bad'}):
        with pytest.raises(ValidationError):
            api.ExportBody.model_validate(payload)
    failed = api.export_bundle(api.ExportBody(token=body.token, digest='0' * 64))
    assert failed.status_code == 409 and failed.headers['cache-control'] == 'no-store'
    assert '重新生成预览' in json.loads(failed.body)['detail']
    assert json.loads(failed.body)['code'] == 'preview_digest_mismatch'
    expired = api.export_bundle(api.ExportBody(token='missing', digest='0' * 64))
    assert expired.status_code == 410 and expired.headers['cache-control'] == 'no-store'
    assert '预览已过期' in json.loads(expired.body)['detail']
    assert {route.path for route in api.router.routes} == {
        '/diagnostics/bundle/preview', '/diagnostics/bundle/export'}
    assert all(route.methods == {'POST'} for route in api.router.routes)


def test_dependencies_find_default_without_loading_settings(tmp_path, monkeypatch):
    from app import diagnostic_bundle as module, settings
    executable = tmp_path / 'tshark.exe'
    executable.touch()
    def forbidden(*args, **kwargs):
        pytest.fail('unsafe settings loader or resolver used')
    monkeypatch.setattr(settings, 'load_settings', forbidden)
    monkeypatch.setattr(module.tshark_service, 'resolve_tshark', forbidden)
    monkeypatch.setattr(settings, '_detect_tshark', forbidden)
    monkeypatch.setattr(settings, '_COMMON_TSHARK_PATHS', [])
    monkeypatch.setattr(module.paths, 'PROJECT_ROOT', tmp_path)
    monkeypatch.setenv('PATH', str(tmp_path))
    monkeypatch.setattr(module.tshark_service, 'decoder_version', lambda path: '4.4.1' if path == str(executable) else None)
    monkeypatch.setattr(module, '_interface_count', lambda path: 2 if path == str(executable) else None)
    monkeypatch.setattr(module.sys, 'platform', 'synthetic')
    for config in ({}, {'tshark_path': str(tmp_path / 'missing')}):
        dependencies = module.collect_dependencies(config)
        assert dependencies['tshark'] == 'available'
        assert dependencies['tshark_version'] == '4.4.1'
        assert dependencies['interface_count'] == 2
        assert dependencies['capture_permission'] == 'not_tested'
    assert module.settings_summary({})['tshark_path_configured'] is False


@pytest.fixture
def synthetic_dependency_paths(monkeypatch):
    """All Windows namespace, file and child-process boundaries are synthetic."""
    import ctypes
    import stat
    from pathlib import Path
    from types import SimpleNamespace
    from app import diagnostic_bundle as module
    state = SimpleNamespace(probes=[], inspected=[], launched=[], devices=[],
                            reparse=None, device=r'\Device\HarddiskVolume7')
    def query(drive, buffer, size):
        state.devices.append(drive)
        buffer.value = state.device
        return len(state.device) + 2 if state.device else 0
    monkeypatch.setattr(ctypes, 'WinDLL', lambda *a, **kw: SimpleNamespace(QueryDosDeviceW=query))
    def lstat(path, *args, **kwargs):
        value = str(path)
        state.inspected.append(value)
        return SimpleNamespace(st_mode=stat.S_IFREG if value.endswith(('.exe', '.dll')) else stat.S_IFDIR,
                               st_file_attributes=0x400 if value == state.reparse else 0)
    monkeypatch.setattr(Path, 'lstat', lstat)
    monkeypatch.setattr(Path, 'is_file', lambda p: state.probes.append(str(p)) or False)
    monkeypatch.setattr(module.os.path, 'isfile', lambda p: state.probes.append(str(p)) or True)
    monkeypatch.setattr(module.tshark_service, 'decoder_version',
                        lambda p: state.launched.append(p) or '4.4.1')
    monkeypatch.setattr(module, '_interface_count', lambda p: state.launched.append(p) or 2)
    monkeypatch.setattr(module.settings, '_COMMON_TSHARK_PATHS', [])
    monkeypatch.setattr(module.paths, 'PROJECT_ROOT', Path(r'C:\bundle'))
    monkeypatch.setenv('PATH', '')
    monkeypatch.setenv('WINDIR', r'C:\Windows')
    return module, state


@pytest.mark.parametrize('candidate', [
    r'\\synthetic.invalid\share\tshark.exe', '//synthetic.invalid/share/tshark.exe',
    r'\\?\UNC\synthetic.invalid\share\tshark.exe', r'\\.\UNC\synthetic.invalid\share\tshark.exe',
    r'\??\UNC\synthetic.invalid\share\tshark.exe', r'\\?\C:\tools\tshark.exe',
    r'C:tools\tshark.exe', r'\tools\tshark.exe', r'C:\link\..\tshark.exe',
])
def test_diagnostic_rejects_unsafe_path_before_probe(synthetic_dependency_paths, monkeypatch, candidate):
    module, state = synthetic_dependency_paths
    monkeypatch.setattr(module.settings, '_detect_tshark', lambda: '')
    result = module.collect_dependencies({'tshark_path': candidate})
    assert candidate not in state.probes
    assert candidate not in state.inspected
    assert candidate not in state.launched
    assert result['tshark'] == 'unavailable'


@pytest.mark.parametrize('windows,device,reparse', [
    (r'\\synthetic.invalid\windows', r'\Device\HarddiskVolume7', None),
    (r'Z:\Windows', r'\Device\Mup\server\share', None),
    (r'C:\redirect', r'\Device\HarddiskVolume7', r'C:\redirect'),
])
def test_diagnostic_npcap_filters_windir_before_probe(synthetic_dependency_paths, monkeypatch, windows, device, reparse):
    module, state = synthetic_dependency_paths
    state.device, state.reparse = device, reparse
    monkeypatch.setenv('WINDIR', windows)
    result = module.collect_dependencies({'tshark_path': r'\\synthetic.invalid\tshark.exe'})
    assert state.probes == [] and state.launched == []
    assert not any(p.startswith(windows + '\\') for p in state.inspected)
    assert result['npcap'] == 'unknown' and result['tshark'] == 'unavailable'


def test_diagnostic_accepts_local_disk_files(synthetic_dependency_paths):
    module, state = synthetic_dependency_paths
    result = module.collect_dependencies({'tshark_path': r'C:\tools\tshark.exe'})
    assert result['tshark'] == 'available' and result['tshark_version'] == '4.4.1'
    assert result['npcap'] == 'files_detected' and result['interface_count'] == 2
    assert state.launched == [r'C:\tools\tshark.exe'] * 2
    assert state.inspected.index('C:\\') < state.inspected.index(r'C:\tools') < state.inspected.index(r'C:\tools\tshark.exe')
    assert 'synthetic.invalid' not in json.dumps(result)


@pytest.mark.parametrize('device', [r'\Device\LanmanRedirector\server\share',
    r'\Device\Mup\server\share', r'\??\UNC\server\share', r'\??\C:\alias', ''])
def test_diagnostic_rejects_mapped_or_unknown_drive_before_stat(synthetic_dependency_paths, monkeypatch, device):
    module, state = synthetic_dependency_paths
    state.device = device
    monkeypatch.setattr(module.settings, '_detect_tshark', lambda: '')
    result = module.collect_dependencies({'tshark_path': r'Z:\tools\tshark.exe'})
    assert state.probes == [] and state.inspected == [] and state.launched == []
    assert result['tshark'] == 'unavailable'


@pytest.mark.parametrize('reparse', ['C:\\', r'C:\redirect', r'C:\redirect\tshark.exe'])
def test_diagnostic_rejects_reparse_before_descendant_probe(synthetic_dependency_paths, monkeypatch, reparse):
    module, state = synthetic_dependency_paths
    state.reparse = reparse
    monkeypatch.setattr(module.settings, '_detect_tshark', lambda: '')
    candidate = r'C:\redirect\tshark.exe'
    result = module.collect_dependencies({'tshark_path': candidate})
    assert state.probes == [] and state.launched == []
    assert not any(p != reparse and p.startswith(reparse.rstrip('\\') + '\\') for p in state.inspected)
    assert result['tshark'] == 'unavailable'


@pytest.mark.parametrize('directory,device,reparse', [
    (r'\\synthetic.invalid\share', r'\Device\HarddiskVolume7', None),
    (r'Z:\tools', r'\Device\Mup\server\share', None),
    (r'C:\redirect', r'\Device\HarddiskVolume7', r'C:\redirect'),
])
def test_diagnostic_auto_discovery_filters_path_before_probe(synthetic_dependency_paths, monkeypatch, directory, device, reparse):
    import ntpath
    module, state = synthetic_dependency_paths
    state.device, state.reparse = device, reparse
    # Make other local candidates absent; never delegate discovery to which().
    monkeypatch.setattr(module.paths, 'PROJECT_ROOT', module.Path(r'\\synthetic.invalid\bundle'))
    monkeypatch.setenv('PATH', directory)
    candidate = ntpath.join(directory, 'tshark.exe')
    monkeypatch.setattr(module.settings.shutil, 'which', lambda *a: state.probes.append('which') or candidate)
    result = module.collect_dependencies({})
    assert state.probes == [] and state.launched == []
    assert result['tshark'] == 'unavailable'


def test_dependency_failures_never_export_raw_output(tmp_path, monkeypatch):
    from app import diagnostic_bundle as module, settings
    executable = tmp_path / 'synthetic-tshark.exe'
    executable.touch()
    monkeypatch.setattr(settings, '_detect_tshark', lambda: '')
    monkeypatch.setattr(module.sys, 'platform', 'synthetic')
    monkeypatch.setattr(module.tshark_service, 'decoder_version', lambda path: 'TShark SECRET C:\\private 4.4.1')
    def failed(path):
        raise RuntimeError('Bearer SECRET https://private.example')
    monkeypatch.setattr(module, '_interface_count', failed)
    result = module.collect_dependencies({'tshark_path': str(executable)})
    assert result['tshark_version'] is None
    assert result['interface_count'] is None
    assert result['error'] == 'dependency_detection_failed'
    assert 'SECRET' not in json.dumps(result) and str(tmp_path) not in json.dumps(result)


@pytest.mark.parametrize('mode', ['normal', 'flood', 'timeout', 'invalid', 'exit'])
def test_interface_child_is_bounded_and_only_enumerates(tmp_path, monkeypatch, mode):
    from app import diagnostic_bundle as module
    script = tmp_path / 'fake_decoder.py'
    script.write_text({
        'normal': "print('1. eth0 (PRIVATE MAC 10.23.45.67)')\nprint('2. sshdump (remote)')",
        'flood': "import sys\nsys.stdout.buffer.write(b'X' * 1000000)\nsys.stdout.flush()",
        'timeout': "import time\ntime.sleep(20)",
        'invalid': "import sys\nsys.stdout.buffer.write(b'\\xff\\n')",
        'exit': "import sys\nprint('SECRET')\nsys.exit(3)",
    }[mode], encoding='utf-8')
    original = subprocess.Popen
    children = []
    def synthetic_child(args, **kwargs):
        assert args == ['synthetic-decoder', '-D']
        assert kwargs['stderr'] == subprocess.DEVNULL
        child = original([sys.executable, str(script)], **kwargs)
        children.append(child)
        return child
    monkeypatch.setattr(module.subprocess, 'Popen', synthetic_child)
    monkeypatch.setattr(module.sys, 'platform', 'synthetic')
    try:
        result = module._interface_count('synthetic-decoder')
    except (subprocess.TimeoutExpired, UnicodeError):
        result = None  # collect_dependencies translates these into a fixed code.
    assert result == (1 if mode == 'normal' else None)
    assert children and all(child.poll() is not None for child in children)


def test_content_and_zip_limits_release_reservations(bundle, tmp_path, monkeypatch):
    service = bundle.BundleService(tmp_path)
    original = bundle.environment_summary
    monkeypatch.setattr(bundle, 'environment_summary', lambda: {'padding': 'x' * (1024 * 1024)})
    with pytest.raises(bundle.BundleError) as caught:
        service.preview()
    assert caught.value.status == 413
    # Set content just below 1 MiB, then require rejection of ZIP overhead.
    padding = [100]
    monkeypatch.setattr(bundle, 'environment_summary', lambda: {'padding': 'x' * padding[0]})
    snapshot = bundle.build_snapshot(tmp_path, False)
    padding[0] += 1024 * 1024 - sum(len(data) for _, data in snapshot.files) - 100
    original_zip = zipfile.ZipFile
    def stored_archive(*args, **kwargs):
        kwargs['compression'] = zipfile.ZIP_STORED
        return original_zip(*args, **kwargs)
    monkeypatch.setattr(bundle.zipfile, 'ZipFile', stored_archive)
    with pytest.raises(bundle.BundleError) as caught:
        service.preview()
    assert caught.value.status == 413
    monkeypatch.setattr(bundle, 'environment_summary', original)
    assert all(service.preview() for _ in range(8))


def test_settings_bounds_malformed_types_and_hardlinks(bundle, tmp_path):
    config = tmp_path / 'settings.json'
    config.write_bytes(b'X' * (256 * 1024 + 1))
    assert bundle.BundleService(tmp_path).preview()['omissions']['settings'] == 'too_large'
    config.write_text('{invalid', encoding='utf-8')
    assert bundle.BundleService(tmp_path).preview()['omissions']['settings'] == 'invalid'
    config.write_text(json.dumps({'llm': ['SECRET'], 'masking': 'SECRET', 'kb_dir': {},
                                  'tshark_path': []}), encoding='utf-8')
    preview = bundle.BundleService(tmp_path).preview()
    summary = next(item for item in preview['files'] if item['name'] == 'settings-summary.json')
    assert set(json.loads(summary['content']).values()) == {False}
    os.link(config, tmp_path / 'settings-copy.json')
    assert bundle.BundleService(tmp_path).preview()['omissions']['settings'] == 'unsafe_path'


def test_unreadable_sources_and_generation_failure_are_fixed_codes(bundle, tmp_path, monkeypatch):
    from app.api import diagnostics as api
    def failed(*args, **kwargs):
        raise PermissionError('SECRET C:\\private-user https://internal')
    monkeypatch.setattr(bundle, '_runtime_handle', failed)
    preview = bundle.BundleService(tmp_path).preview(True)
    assert preview['omissions']['settings'] == 'unreadable'
    assert preview['omissions']['logs'] == 'unreadable'
    assert 'SECRET' not in json.dumps(preview)
    monkeypatch.setattr(bundle, 'build_snapshot', failed)
    monkeypatch.setattr(api, 'service', bundle.BundleService(tmp_path))
    response = api.preview_bundle(api.PreviewBody())
    assert response.status_code == 500
    assert response.headers['cache-control'] == 'no-store'
    assert json.loads(response.body)['code'] == 'bundle_generation_failed'
    assert b'SECRET' not in response.body


def test_environment_uses_fixed_labels_and_failure_codes(bundle, monkeypatch):
    monkeypatch.setattr(bundle.platform, 'system', lambda: 'PRIVATE HOST')
    monkeypatch.setattr(bundle.platform, 'machine', lambda: 'PRIVATE USER')
    monkeypatch.setattr(bundle.platform, 'release', lambda: 'PRIVATE VERSION')
    assert bundle.environment_summary()['os'] == 'unknown'
    assert 'PRIVATE' not in json.dumps(bundle.environment_summary())
    def failed():
        raise OSError('PRIVATE PATH')
    monkeypatch.setattr(bundle.platform, 'system', failed)
    assert bundle.environment_summary()['error'] == 'environment_unavailable'
    assert 'PRIVATE' not in json.dumps(bundle.environment_summary())


def test_guarded_asgi_contract_no_network_or_capture(bundle, tmp_path, monkeypatch):
    from fastapi import FastAPI
    from starlette.middleware.trustedhost import TrustedHostMiddleware
    from app.api import diagnostics as api
    from app.main import LocalOriginGuard
    from app import llm, live
    import socket
    def forbidden(*args, **kwargs):
        pytest.fail('diagnostics attempted network, AI, or live capture')
    monkeypatch.setattr(llm, 'test_connection', forbidden)
    monkeypatch.setattr(live.MANAGER, 'start', forbidden)
    monkeypatch.setattr(api, 'service', bundle.BundleService(tmp_path))
    app = FastAPI()  # No application lifespan or real runtime data access.
    app.include_router(api.router, prefix='/api')
    app.add_middleware(LocalOriginGuard)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=['localhost', '127.0.0.1'])
    async def request(path, payload, *, host='127.0.0.1', origin=None, method='POST', query=b''):
        messages = []
        headers = [(b'host', host.encode()), (b'content-type', b'application/json')]
        if origin:
            headers.append((b'origin', origin.encode()))
        scope = {'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1',
                 'method': method, 'scheme': 'http', 'path': path, 'raw_path': path.encode(),
                 'query_string': query, 'root_path': '', 'headers': headers,
                 'client': ('127.0.0.1', 12345), 'server': ('127.0.0.1', 8123)}
        async def receive():
            return {'type': 'http.request', 'body': json.dumps(payload).encode(), 'more_body': False}
        async def send(message):
            messages.append(message)
        await app(scope, receive, send)
        return messages[0]['status'], dict(messages[0]['headers']), b''.join(item.get('body', b'') for item in messages[1:])
    async def exercise():
        # Windows asyncio builds an internal loopback socketpair at loop startup.
        # Install the prohibition afterwards to target endpoint side effects.
        monkeypatch.setattr(socket, 'create_connection', forbidden)
        monkeypatch.setattr(socket.socket, 'connect', forbidden)
        preview_path = '/api/diagnostics/bundle/preview'
        export_path = '/api/diagnostics/bundle/export'
        for path in (preview_path, export_path):
            assert (await request(path, {}, origin='https://evil.example'))[0] == 403
            assert (await request(path, {}, host='evil.example'))[0] == 400
            assert (await request(path, {}, method='GET'))[0] == 405
        status, headers, body = await request(preview_path, {})
        assert status == 200 and headers[b'cache-control'] == b'no-store'
        preview = json.loads(body)
        payload = {key: preview[key] for key in ('token', 'digest')}
        status, headers, zipped = await request(export_path, payload)
        assert status == 200 and headers[b'cache-control'] == b'no-store'
        assert hashlib.sha256(zipped).hexdigest() == preview['digest']
        assert (await request(export_path, {}, query=('token=' + preview['token']).encode()))[0] == 422
        for payload in ({'include_logs': 'false'}, {'include_logs': 1}, {'path': 'SECRET'}):
            status, headers, _ = await request(preview_path, payload)
            assert status == 422
            assert headers[b'cache-control'] == b'no-store'
    asyncio.run(exercise())
