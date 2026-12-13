"""Quality figures must distinguish measured zero, missing data and AI sampling."""
import json
from uuid import uuid4

import pytest

from app import analysis, db, imports, tshark_service
from app.api import reports


def frame(ts=0, tags=None):
    return {'ts': ts, 'analysis': tags or []}


def snapshot(frames, mode='rules', analyzed_frames=None):
    assert hasattr(analysis, 'capture_quality'), 'quality snapshot is not implemented'
    return analysis.capture_quality.snapshot(
        frames, mode, len(frames) if analyzed_frames is None else analyzed_frames)


def test_quality_counts_every_frame_and_uses_time_extrema():
    result = snapshot([frame(4, ['capture_length_checked', 'capture_truncated']),
                       frame(0, ['capture_length_checked']), frame(2, ['capture_length_checked'])])
    assert result['frame_count'] == 3
    assert result['first_ts'] == 0 and result['last_ts'] == 4
    assert result['duration_seconds'] == 4
    assert result['truncated_frames'] == 1
    assert result['length_checked_frames'] == 3
    assert result['truncated_ratio'] == pytest.approx(1 / 3)


def test_partial_length_metadata_does_not_claim_zero_or_full_ratio():
    result = snapshot([frame(1, ['capture_length_checked']), frame(2),
                       frame(3, ['capture_truncated'])])
    assert result['length_checked_frames'] == 2
    assert result['truncated_frames'] == 1
    assert result['truncated_ratio'] is None


@pytest.mark.parametrize('frames', [[], [frame(None)], [frame(float('nan'))],
                                    [frame(1), frame(None)]])
def test_missing_time_or_empty_capture_does_not_become_zero_duration(frames):
    result = snapshot(frames)
    assert result['duration_seconds'] is None
    assert result['truncated_ratio'] is None
    json.dumps(result, allow_nan=False)


def test_single_frame_has_real_zero_duration_and_measured_zero_truncation():
    result = snapshot([frame(0, ['capture_length_checked'])])
    assert result['duration_seconds'] == 0
    assert result['truncated_frames'] == 0
    assert result['truncated_ratio'] == 0


@pytest.mark.parametrize('cap_len,wire_len,checked,truncated', [
    ('60', '100', True, True), ('100', '100', True, False),
    (None, '100', False, False), ('bad', '100', False, False),
    ('-1', '100', False, False), ('101', '100', False, False),
])
def test_parser_marks_only_valid_length_observations(cap_len, wire_len, checked, truncated):
    result = tshark_service.parse_ek_layers({'frame_number': ['1'], 'frame_time_epoch': ['0'],
        'frame_len': [wire_len], **({'frame_cap_len': [cap_len]} if cap_len is not None else {})})
    assert ('capture_length_checked' in result['analysis']) is checked
    assert ('capture_truncated' in result['analysis']) is truncated


def test_missing_timestamp_is_not_measured_epoch_zero():
    parsed = tshark_service.parse_ek_layers({'frame_number': ['1'], 'frame_len': ['60']})
    assert 'capture_timestamp_unknown' in parsed['analysis']
    assert snapshot([parsed])['duration_seconds'] is None


@pytest.fixture
def capture_id(tmp_path):
    key = imports.create_capture(str(tmp_path / 'synthetic.pcap'))
    db.executemany('INSERT INTO frames(capture_id,no,ts,analysis) VALUES (?,?,?,?)',
        [(key, i, float(i), json.dumps(['capture_length_checked'] +
         (['capture_truncated'] if i == 100 else []))) for i in range(1, 301)])
    db.execute("UPDATE captures SET status='ready',frame_count=300,first_ts=1,last_ts=300 WHERE id=?", (key,))
    yield key
    db.execute('DELETE FROM reports WHERE capture_id=?', (key,))
    db.execute('DELETE FROM frames WHERE capture_id=?', (key,))
    db.execute('DELETE FROM captures WHERE id=?', (key,))


@pytest.mark.parametrize('mode,count', [('rules', 300), ('ai_direct', 200)])
def test_analysis_persists_full_capture_quality_independent_of_ai_sample(capture_id, monkeypatch, mode, count):
    monkeypatch.setattr(analysis, '_load_z_stats', lambda _: {})
    monkeypatch.setattr(analysis.llm, 'is_configured', lambda _: mode == 'ai_direct')
    monkeypatch.setattr(analysis.llm, 'generate_direct_analysis', lambda *args: 'isolated test')
    report_id = analysis.analyze_capture(capture_id, mode=mode)
    report = reports.report_detail(report_id)
    quality = (report['coverage'] or {}).get('quality')
    assert quality is not None, 'quality snapshot missing from saved report'
    assert quality['frame_count'] == 300 and quality['truncated_frames'] == 1
    assert quality['analyzed_frames'] == count and quality['mode'] == mode
    assert quality['duration_seconds'] == 299
    panel = report['quality_overview']
    assert any('截断' in metric['label'] for metric in panel['metrics'])
    db.execute('DELETE FROM frames WHERE capture_id=?', (capture_id,))
    assert reports.report_detail(report_id)['quality_overview'] == panel


def test_legacy_report_quality_is_unknown_and_exported_consistently():
    rep = {'id': uuid4().hex, 'capture_id': 'legacy', 'created_at': 0,
           'analysis_mode': 'rules', 'findings': [], 'coverage': None}
    for content in (reports._report_html(rep, None), reports._report_markdown(rep, None)):
        assert '抓包质量概览' in content
        assert '未记录' in content
        assert '不等于网络健康' in content


def test_ai_sample_and_quality_are_distinct_in_export():
    quality = snapshot([frame(0, ['capture_length_checked'])] * 300, 'ai_direct', 200)
    rep = {'id': 'sample', 'capture_id': 'sample', 'created_at': 0, 'analysis_mode': 'ai_direct',
           'findings': [], 'coverage': {'mode': 'ai_direct', 'quality': quality}}
    for content in (reports._report_html(rep, None), reports._report_markdown(rep, None)):
        assert '200 / 300' in content
        assert '0.00%' in content
        assert '双向' in content


@pytest.mark.tshark
def test_real_tshark_full_and_truncated_packet_quality(tmp_path, monkeypatch):
    import struct
    import pcapcraft as pc
    packet = pc.eth_ip_udp('02:00:00:00:00:01', '192.0.2.1', '02:00:00:00:00:53',
                          '192.0.2.53', 53001, 53, pc.dns_message(1, 'example.test', False))
    data = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    data += struct.pack('<IIII', 1, 0, len(packet), len(packet)) + packet
    data += struct.pack('<IIII', 2, 0, 42, len(packet)) + packet[:42]
    path = tmp_path / 'synthetic-truncated.pcap'
    path.write_bytes(data)
    key = imports.create_capture(str(path))
    monkeypatch.setattr(analysis, '_load_z_stats', lambda _: {})
    try:
        imports.import_sync(key, str(path))
        assert db.query_one('SELECT status FROM captures WHERE id=?', (key,))['status'] == 'ready'
        report = reports.report_detail(analysis.analyze_capture(key))
        quality = report['coverage']['quality']
        assert quality['frame_count'] == quality['length_checked_frames'] == 2
        assert quality['truncated_frames'] == 1 and quality['truncated_ratio'] == .5
        assert quality['duration_seconds'] == 1
        assert any(m['value'] == '50.00%' for m in report['quality_overview']['metrics'])
    finally:
        db.execute('DELETE FROM reports WHERE capture_id=?', (key,))
        db.execute('DELETE FROM frames WHERE capture_id=?', (key,))
        db.execute('DELETE FROM captures WHERE id=?', (key,))


def test_legacy_coverage_counters_are_unknown_not_zero():
    for coverage in ({'mode': 'ai_direct'}, {'note': 'legacy'}):
        text = '\n'.join(reports._coverage_lines_md(coverage))
        assert '未记录' in text
        assert '共 0' not in text
