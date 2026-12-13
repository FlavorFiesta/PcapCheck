"""Historical decoder snapshots and reproducible comparison metadata; synthetic data only."""
import importlib
import importlib.util
import io
import json
import shutil
import sqlite3
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from app import analysis, db, imports, live, tshark_service

ROOT = Path(__file__).resolve().parents[2]


def context_module():
    assert importlib.util.find_spec('app.comparison_context'), 'comparison metadata is missing'
    return importlib.import_module('app.comparison_context')


@pytest.fixture
def isolated_db(tmp_path, monkeypatch):
    monkeypatch.setattr(db, 'DB_PATH', tmp_path / 'metadata.db')
    monkeypatch.setattr(db, '_local', threading.local())
    monkeypatch.setattr(db, 'ensure_dirs', lambda: None)
    yield db.DB_PATH
    conn = getattr(db._local, 'conn', None)
    if conn:
        conn.close()


def test_old_database_migrates_without_rewriting_history(isolated_db):
    with sqlite3.connect(isolated_db) as conn:
        conn.execute('CREATE TABLE captures(id TEXT PRIMARY KEY,name TEXT)')
        conn.execute("INSERT INTO captures VALUES ('old','historical')")
        conn.execute('CREATE TABLE reports(id TEXT PRIMARY KEY, findings TEXT)')
        conn.execute("INSERT INTO reports VALUES ('saved','[1, 2]')")
        conn.execute('CREATE TABLE frames(capture_id TEXT,no INTEGER,stream INTEGER,info TEXT)')
        conn.execute("INSERT INTO frames VALUES ('old',1,0,'saved frame')")
    db.init_db()
    db.init_db()
    columns = {r['name']: r for r in db.query('PRAGMA table_info(captures)')}
    assert 'decoder_version' in columns, 'nullable decoder migration is missing'
    assert columns['decoder_version']['notnull'] == 0
    assert columns['import_fingerprint']['notnull'] == 0
    row = db.query_one("SELECT * FROM captures WHERE id='old'")
    assert dict(row) == {'id': 'old', 'name': 'historical', 'decoder_version': None, 'import_fingerprint': None, 'import_pid': None}
    assert dict(db.query_one("SELECT * FROM reports WHERE id='saved'")) == {
        'id': 'saved', 'findings': '[1, 2]', 'coverage': None, 'analysis_mode': 'rules'}
    assert db.query_one('SELECT info FROM frames')['info'] == 'saved frame'


def test_unrelated_migration_error_is_not_swallowed(isolated_db):
    with sqlite3.connect(isolated_db) as conn:
        conn.execute('CREATE VIEW reports AS SELECT 1 AS id')
    with pytest.raises(sqlite3.OperationalError):
        db.init_db()


def synthetic_import(tmp_path, monkeypatch):
    path = tmp_path / 'synthetic.pcap'
    path.write_bytes(b'synthetic fixture; decoder is stubbed')
    monkeypatch.setattr(tshark_service, 'resolve_tshark', lambda explicit=None: explicit or 'chosen-decoder')
    monkeypatch.setattr(tshark_service, 'iter_ek', lambda executable, args, **kw: iter([
        {'frame_number': ['1'], 'frame_time_epoch': ['2'], 'frame_len': ['60']}]))
    return path


@pytest.mark.parametrize('version', ['4.4.9', None])
def test_import_records_selected_decoder_and_probe_failure_is_nonfatal(tmp_path, monkeypatch, version):
    path = synthetic_import(tmp_path, monkeypatch)
    def probe(executable):
        assert executable == 'chosen-decoder'
        return version
    monkeypatch.setattr(tshark_service, 'decoder_version', probe, raising=False)
    key = imports.create_capture(str(path))
    imports.import_sync(key, str(path))
    cap = dict(db.query_one('SELECT * FROM captures WHERE id=?', (key,)))
    assert cap['status'] == 'ready'
    assert 'decoder_version' in cap, 'import decoder snapshot is missing'
    assert cap['decoder_version'] == version


def test_retry_clears_snapshot_before_launch_then_records_new_decoder(tmp_path, monkeypatch):
    path = synthetic_import(tmp_path, monkeypatch)
    assert 'decoder_version' in {r['name'] for r in db.query('PRAGMA table_info(captures)')}
    key = imports.create_capture(str(path))
    db.execute("UPDATE captures SET status='error',decoder_version='4.0.0' WHERE id=?", (key,))
    pending = []
    monkeypatch.setattr(imports, '_launch_import', lambda *args: pending.append(args))
    imports.retry_import(key)
    cap = dict(db.query_one('SELECT * FROM captures WHERE id=?', (key,)))
    assert cap['decoder_version'] is None
    monkeypatch.setattr(tshark_service, 'decoder_version', lambda executable: '4.4.9', raising=False)
    imports.import_sync(*pending[0])
    assert db.query_one('SELECT * FROM captures WHERE id=?', (key,))['decoder_version'] == '4.4.9'


def test_live_export_retains_explicit_decoder_and_snapshots_actual_reimport(tmp_path, monkeypatch):
    synthetic_import(tmp_path, monkeypatch)
    monkeypatch.setattr(live, 'DATA_DIR', tmp_path)
    monkeypatch.setattr(live, 'ensure_dirs', lambda: None)
    monkeypatch.setattr(threading.Thread, 'start', lambda self: None)
    probes = []
    def probe(executable):
        probes.append(executable)
        return '4.4.9' if executable == 'explicit-decoder' else '3.0.0'
    monkeypatch.setattr(tshark_service, 'decoder_version', probe, raising=False)
    class Process:
        def poll(self): return 0
    monkeypatch.setattr(tshark_service, '_popen', lambda *args, **kwargs: Process())
    manager = live.LiveManager()
    try:
        manager.start('synthetic-interface', tshark_path='explicit-decoder')
        manager._temp_pcap.write_bytes(b'synthetic')
        monkeypatch.setattr(imports, '_launch_import', imports.import_sync)
        key = manager.export_buffer()
        cap = dict(db.query_one('SELECT * FROM captures WHERE id=?', (key,)))
        assert cap.get('decoder_version') == '4.4.9'
        assert probes and set(probes) == {'explicit-decoder'}
    finally:
        manager._thread = None
        manager.stop()


@pytest.mark.parametrize('output,code,want', [
    ('TShark (Wireshark) 4.4.9 (v4.4.9-0-test)\nprivate build details', 0, '4.4.9'),
    ('TShark (Wireshark) 4.2.0rc1\n', 0, '4.2.0rc1'),
    ('TShark (Wireshark) 4.4.9\n', 1, None),
    ('unrecognized 4.4.9\n', 0, None),
    ('TShark (Wireshark) 4.4.9evil\n', 0, None),
    ('TShark (Wireshark) 4.4.9\n' + 'x' * 10000, 0, None),
], ids=['release', 'release-candidate', 'nonzero-exit', 'unknown', 'invalid-suffix', 'oversized'])
def test_decoder_probe_accepts_only_bounded_recognized_versions(monkeypatch, output, code, want):
    assert hasattr(tshark_service, 'decoder_version'), 'version probe is missing'
    real_popen = subprocess.Popen
    def child(command, **kwargs):
        assert command == ['selected executable', '--version']
        return real_popen([sys.executable, '-c',
            'import sys; sys.stdout.write(' + repr(output) + '); sys.exit(' + str(code) + ')'], **kwargs)
    monkeypatch.setattr(subprocess, 'Popen', child)
    assert tshark_service.decoder_version('selected executable') == want


def test_decoder_probe_times_out_and_handles_missing_binary(monkeypatch):
    assert hasattr(tshark_service, 'decoder_version'), 'version probe is missing'
    real_popen = subprocess.Popen
    children = []
    def child(command, **kwargs):
        proc = real_popen([sys.executable, '-c', 'import time; time.sleep(30)'], **kwargs)
        children.append(proc)
        return proc
    monkeypatch.setattr(subprocess, 'Popen', child)
    assert tshark_service.decoder_version('slow') is None
    assert children[0].poll() is not None
    monkeypatch.setattr(subprocess, 'Popen', real_popen)
    assert tshark_service.decoder_version('missing-decoder-fixture.exe') is None


def test_decoder_probe_cleanup_error_still_means_unknown(monkeypatch):
    class Process:
        stdout = io.BytesIO(b'')
        def poll(self): return None
        def wait(self, timeout): raise subprocess.TimeoutExpired('synthetic', timeout)
        def kill(self): raise PermissionError('synthetic cleanup failure')
    monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: Process())
    assert tshark_service.decoder_version('synthetic') is None


def fingerprint_tree(tmp_path):
    module = context_module()
    for name in module.FINGERPRINT_FILES:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'first\nsecond\n')
    return module


def test_fingerprint_normalizes_newlines_and_requires_all_files(tmp_path):
    module = fingerprint_tree(tmp_path)
    before = module.generate_fingerprint(tmp_path)
    assert isinstance(before, str) and len(before) == 64
    path = tmp_path / 'backend/app/analysis.py'
    path.write_bytes(b'first\r\nsecond\r\n')
    assert module.generate_fingerprint(tmp_path) == before
    path.write_bytes(b'first\nchanged\n')
    assert module.generate_fingerprint(tmp_path) != before
    path.unlink()
    assert module.generate_fingerprint(tmp_path) is None


def test_context_is_fixed_at_start_and_does_not_probe_current_decoder(monkeypatch):
    module = context_module()
    before = module.report_context({'decoder_version': '4.0.1'})
    monkeypatch.setattr(module, 'generate_fingerprint', lambda root: 'changed on disk')
    monkeypatch.setattr(tshark_service, 'decoder_version', lambda exe: pytest.fail('historical version was probed'), raising=False)
    assert module.report_context({'decoder_version': '4.0.1'}) == before
    assert before == {'schema_version': 1, 'application_version': '1.2.1',
        'rules_fingerprint': before['rules_fingerprint'], 'decoder_version': '4.0.1',
        'import_fingerprint': None, 'capture_point': None, 'business_scope': None}
    assert before['rules_fingerprint'] is not None
    assert module.report_context({})['decoder_version'] is None


def test_build_resource_matches_source_and_bad_or_missing_resource_is_unknown(tmp_path):
    module = fingerprint_tree(tmp_path)
    resource = tmp_path / 'comparison_fingerprint.json'
    module.write_resource(tmp_path, resource)
    assert module.load_resource(resource) == module.generate_fingerprint(tmp_path)
    for data in ('{}', '{bad', '{"schema_version":1,"rules_fingerprint":"bad"}'):
        resource.write_text(data, encoding='utf-8')
        assert module.load_resource(resource) is None
    resource.unlink()
    assert module.load_resource(resource) is None


@pytest.mark.parametrize('packaged', [False, True])
def test_frozen_process_uses_packaged_resource_without_source_fallback(tmp_path, packaged):
    module = context_module()
    package = tmp_path / 'app'
    package.mkdir()
    for name in ('__init__.py', 'comparison_context.py'):
        shutil.copyfile(ROOT / 'backend/app' / name, package / name)
    if packaged:
        module.write_resource(ROOT, package / module.RESOURCE_NAME)
    result = subprocess.run([sys.executable, '-c',
        'import sys,json; sys.frozen=True; from app.comparison_context import report_context; '
        'print(json.dumps(report_context({})))'], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    expected = module.generate_fingerprint(ROOT) if packaged else None
    assert json.loads(result.stdout)['rules_fingerprint'] == expected


def test_source_fingerprint_stays_fixed_when_disk_changes_until_restart(tmp_path):
    module = fingerprint_tree(tmp_path)
    package = tmp_path / 'backend/app'
    for name in ('__init__.py', 'comparison_context.py'):
        shutil.copyfile(ROOT / 'backend/app' / name, package / name)
    script = (
        'from pathlib import Path; from app import comparison_context as c; '
        'before = c.report_context({}); '
        'Path("app/analysis.py").write_text("changed on disk"); '
        'assert c.generate_fingerprint(Path("..")) != before["rules_fingerprint"]; '
        'assert c.report_context({}) == before; print(before["rules_fingerprint"])')
    result = subprocess.run([sys.executable, '-c', script], cwd=tmp_path / 'backend',
        capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    restart = subprocess.run([sys.executable, '-c',
        'from app.comparison_context import RULES_FINGERPRINT; print(RULES_FINGERPRINT)'],
        cwd=tmp_path / 'backend', capture_output=True, text=True)
    assert restart.returncode == 0, restart.stderr
    assert restart.stdout.strip() != result.stdout.strip()


def test_build_refuses_incomplete_source_instead_of_emitting_partial_digest(tmp_path):
    module = context_module()
    destination = tmp_path / 'resource.json'
    with pytest.raises(ValueError, match='incomplete'):
        module.write_resource(tmp_path, destination)
    assert not destination.exists()


def test_health_and_report_metadata_share_application_version():
    from app.main import health
    assert health()['version'] == context_module().report_context({})['application_version'] == '1.2.1'


def test_saved_rule_report_uses_capture_snapshot(tmp_path, monkeypatch):
    path = synthetic_import(tmp_path, monkeypatch)
    monkeypatch.setattr(tshark_service, 'decoder_version', lambda exe: '4.0.1', raising=False)
    key = imports.create_capture(str(path))
    imports.import_sync(key, str(path))
    monkeypatch.setattr(analysis, '_load_z_stats', lambda path: {})
    monkeypatch.setattr(tshark_service, 'decoder_version', lambda exe: '4.4.9', raising=False)
    report_id = analysis.analyze_capture(key)
    coverage = json.loads(db.query_one('SELECT coverage FROM reports WHERE id=?', (report_id,))['coverage'])
    assert 'comparison_context' in coverage, 'report metadata is missing'
    assert coverage['comparison_context']['decoder_version'] == '4.0.1'


def test_new_rule_reports_preserve_distinct_import_pipelines_after_upgrade(tmp_path,monkeypatch):
    from test_report_comparison import report,finding
    from app.report_comparison import compare
    module=context_module()
    path=synthetic_import(tmp_path,monkeypatch)
    monkeypatch.setattr(tshark_service,'decoder_version',lambda exe:'4.6.8')
    monkeypatch.setattr(module,'RULES_FINGERPRINT','a'*64)
    first=imports.create_capture(str(path));imports.import_sync(first,str(path))
    monkeypatch.setattr(module,'RULES_FINGERPRINT','b'*64)
    second=imports.create_capture(str(path));imports.import_sync(second,str(path))
    ca=dict(db.query_one('SELECT * FROM captures WHERE id=?',(first,)))
    cb=dict(db.query_one('SELECT * FROM captures WHERE id=?',(second,)))
    assert ca.get('import_fingerprint')=='a'*64
    assert cb.get('import_fingerprint')=='b'*64
    a,b=report(findings=[finding(retrans_count=10,tcp_frames=100)]),report('b',[finding(retrans_count=20,tcp_frames=100)])
    a['coverage']['comparison_context']=module.report_context(ca)
    b['coverage']['comparison_context']=module.report_context(cb)
    assert a['coverage']['comparison_context']['rules_fingerprint']==b['coverage']['comparison_context']['rules_fingerprint']
    result=compare(a,b)
    assert not result['quantitative'] and result['groups'][0]['metrics']==[]
    db.execute("UPDATE captures SET status='error' WHERE id=?",(first,))
    pending=[];monkeypatch.setattr(imports,'_launch_import',lambda *args:pending.append(args))
    imports.retry_import(first)
    assert db.query_one('SELECT * FROM captures WHERE id=?',(first,))['import_fingerprint'] is None
    imports.import_sync(*pending[0])
    assert db.query_one('SELECT * FROM captures WHERE id=?',(first,))['import_fingerprint']=='b'*64


def test_public_export_includes_approved_specs_and_plans(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT))
    monkeypatch.syspath_prepend(str(ROOT / 'tools'))
    from tools import export_public_source as exporter
    # Exercise the real allowlist and scanner without racing other contributors'
    # unfinished files in the shared exported workspace.
    source = tmp_path / 'input'
    destination = tmp_path / 'source'
    documents = ('docs/superpowers/plans/2026-10-25-report-comparison.md',
                 'docs/superpowers/specs/2026-10-25-report-comparison-design.md')
    for relative in (*documents, 'tools/check_public_source.py'):
        target = source / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    for name in ('conftest.py', 'pcapcraft.py'):
        target = source / 'backend/tests' / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('# synthetic export fixture\n', encoding='utf-8')
    monkeypatch.setattr(exporter, 'ROOT', source)
    monkeypatch.setattr(exporter, 'FILES', ['tools/check_public_source.py'])
    monkeypatch.setattr(sys, 'argv', ['export_public_source.py', '--output', str(destination)])
    exporter.main()
    for relative in documents:
        assert (destination / relative).is_file(), 'approved design/plan omitted from source export'


def test_release_version_matches_all_launchers_and_installer():
    from app import __version__
    import json
    root = Path(__file__).resolve().parents[2]
    for file in ("package.json", "package-lock.json"):
        data = json.loads((root / "frontend" / file).read_text(encoding="utf8"))
        assert data["version"] == __version__
        if "packages" in data:
            assert data["packages"][""]["version"] == __version__
    for file, label in (("desktop_gui/main.py", f'text="v{__version__}"'),
                        ("packaging/PcapCheck.iss", f'#define MyAppVersion "{__version__}"'),
                        ("packaging/portable-data/README.txt", f"免安装版 {__version__}")):
        assert label in (root / file).read_text(encoding="utf8")
