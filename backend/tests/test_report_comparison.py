import copy
import json
import uuid
import asyncio
from types import SimpleNamespace

import pytest
from app import db
from app.main import app


def finding(rule='R01_RETRANS_STORM', **stats):
    return dict(rule_id=rule, tier='suspect', title='test', evidence_frames=[1], stats=stats)


def report(id='a', findings=None, **extra):
    return dict(id=id, capture_id='cap-' + id, capture_name=id + '.pcap', created_at=1,
                analysis_mode='rules', findings=findings or [], coverage={'comparison_context': {
                    'schema_version': 1, 'rules_fingerprint': 'a' * 64, 'import_fingerprint': 'a' * 64, 'decoder_version': '4.6.8'},
                    'quality': {'frame_count': 100, 'duration_seconds': 1, 'truncated_ratio': 0}}, **extra)


def compare(a, b):
    from app import report_comparison
    return report_comparison.compare(a, b)


def test_duplicate_groups_and_swap_do_not_pair_capture_local_evidence():
    a = report(findings=[finding(), finding(), finding('OLD')])
    b = report('b', [finding(), finding('NEW')])
    value = compare(a, b)
    groups = {g['rule_id']: g for g in value['groups']}
    assert len(groups['R01_RETRANS_STORM']['a']) == 2
    assert groups['R01_RETRANS_STORM']['metrics'] == []
    assert groups['OLD']['category'] == 'not_seen'
    assert groups['NEW']['category'] == 'new'
    reverse = {g['rule_id']: g for g in compare(b, a)['groups']}
    assert reverse['OLD']['category'] == 'new'
    assert reverse['NEW']['category'] == 'not_seen'
    assert value['a']['capture_id'] == 'cap-a'
    assert value['b']['capture_id'] == 'cap-b'


@pytest.mark.parametrize('mode', ['ai_direct', None, 'mystery'])
def test_non_rule_reports_disable_classification(mode):
    a, b = report(findings=[finding()]), report('b')
    b['analysis_mode'] = mode
    result = compare(a, b)
    assert result['status'] == '仅并列查看'
    assert all(g['category'] == 'parallel' and not g['metrics'] for g in result['groups'])


@pytest.mark.parametrize('bad', [None, {}, '[broken', [{}], [{'rule_id': ''}], [{'rule_id': 42}]])
def test_corrupt_findings_never_means_empty(bad):
    a = report()
    a['findings'] = bad
    with pytest.raises(ValueError):
        compare(a, report('b'))


def test_metric_units_and_missing_values():
    a = report(findings=[finding(retrans_count=10, tcp_frames=100, retrans_ratio=999, streams_affected=2)])
    b = report('b', [finding(retrans_count=20, tcp_frames=100, retrans_ratio=0, streams_affected=3)])
    metrics = {m['key']: m for m in compare(a, b)['groups'][0]['metrics']}
    assert metrics['retrans_count']['delta'] == 10
    assert metrics['retrans_ratio']['delta'] == pytest.approx(10)
    assert metrics['retrans_ratio']['unit'] == '百分点'
    assert metrics['retrans_ratio']['a'] == pytest.approx(10)
    rev = {m['key']: m for m in compare(b, a)['groups'][0]['metrics']}
    assert rev['retrans_ratio']['delta'] == pytest.approx(-10)
    b['findings'][0]['stats'] = dict(retrans_count=True, tcp_frames=0, streams_affected=float('inf'))
    metrics = {m['key']: m for m in compare(a, b)['groups'][0]['metrics']}
    assert metrics['retrans_ratio']['delta'] is None
    assert metrics['retrans_count']['delta'] is None
    assert metrics['streams_affected']['delta'] is None


@pytest.mark.parametrize('context', [{}, {'rules_fingerprint': 'b'*64, 'decoder_version': '4.6.8'},
                                      {'rules_fingerprint': 'a'*64, 'decoder_version': None}])
def test_unknown_context_preserves_sets_without_quantification(context):
    a, b = report(findings=[finding()]), report('b', [finding()])
    b['coverage']['comparison_context'] = context
    r = compare(a, b)
    assert r['status'] == '有限可比' and not r['quantitative']
    assert r['groups'][0]['category'] == 'persistent'
    assert r['groups'][0]['metrics'] == []


def test_missing_import_identity_never_uses_current_rule_identity():
    a,b=report(findings=[finding()]),report('b',[finding()])
    del a['coverage']['comparison_context']['import_fingerprint']
    assert not compare(a,b)['quantitative']


def test_large_finite_counts_do_not_overflow_percentage_or_export():
    from app.report_comparison import digest
    a = report(findings=[finding(retrans_count=1e308, tcp_frames=1e308)])
    b = report('b', [finding(retrans_count=5e307, tcp_frames=1e308)])
    result = compare(a, b)
    metrics = {m['key']: m for m in result['groups'][0]['metrics']}
    assert metrics['retrans_ratio']['a'] == 100
    assert metrics['retrans_ratio']['b'] == 50
    assert metrics['retrans_ratio']['delta'] == -50
    assert len(digest(result)) == 64


def test_no_input_mutation_and_unknown_metric_not_subtracted():
    a, b = report(findings=[finding('CUSTOM', value=1)]), report('b', [finding('CUSTOM', value=5)])
    before = copy.deepcopy((a,b))
    assert compare(a,b)['groups'][0]['metrics'] == []
    assert (a,b) == before


def test_ai_parallel_keeps_saved_narrative_without_semantic_diff():
    a,b=report(),report('b')
    b.update(analysis_mode='ai_direct', narrative='保存的 AI 原文', summary='摘要')
    value=compare(a,b)
    assert value['b']['narrative']=='保存的 AI 原文'
    assert value['b']['summary']=='摘要'
    assert value['status']=='仅并列查看'


def seed_report(name):
    id = uuid.uuid4().hex
    r = report(id, [finding(title=1)])
    db.execute('INSERT INTO reports(id,capture_id,created_at,engine,analysis_mode,findings,coverage) VALUES(?,?,?,?,?,?,?)',
               (id, 'missing-cap', 1, 'rules-v1', 'rules', json.dumps(r['findings']), json.dumps(r['coverage'])))
    return id


def test_api_export_bound_to_snapshot_and_guarded():
    class Client:
        def post(self, url, **kwargs):
            async def request():
                body = json.dumps(kwargs['json']).encode()
                headers = [(b'host', b'127.0.0.1'), (b'content-type', b'application/json')]
                headers += [(k.lower().encode(), v.encode()) for k,v in kwargs.get('headers', {}).items()]
                messages = []
                async def receive():
                    return {'type': 'http.request', 'body': body, 'more_body': False}
                async def send(message):
                    messages.append(message)
                await app({'type': 'http', 'asgi': {'version': '3.0'}, 'http_version': '1.1',
                           'method': 'POST', 'scheme': 'http', 'path': url, 'raw_path': url.encode(),
                           'root_path': '', 'query_string': b'', 'headers': headers,
                           'client': ('127.0.0.1', 1234), 'server': ('127.0.0.1', 8123)}, receive, send)
                text = b''.join(m.get('body', b'') for m in messages).decode()
                return SimpleNamespace(status_code=messages[0]['status'], text=text, json=lambda: json.loads(text))
            return asyncio.run(request())
    client = Client()
    a, b = seed_report('a'), seed_report('b')
    try:
        ids = {'a_id': a, 'b_id': b}
        response = client.post('/api/comparisons', json=ids)
        assert response.status_code == 200
        payload = {**ids, 'digest': response.json()['digest'], 'format': 'html'}
        output = client.post('/api/comparisons/export', json=payload)
        assert output.status_code == 200
        assert client.post('/api/comparisons/export',json={**payload,'digest':'非法摘要'}).status_code==400
        assert '本次未再命中不等于问题已修复' in output.text
        assert '未脱敏' in output.text
        db.execute('UPDATE reports SET findings=? WHERE id=?', (json.dumps([finding('NEW')]), b))
        assert client.post('/api/comparisons/export', json=payload).status_code == 409
        assert client.post('/api/comparisons', json={'a_id': a, 'b_id': a}).status_code == 400
        assert client.post('/api/comparisons', json={'a_id': a, 'b_id': 'missing'}).status_code == 404
        assert client.post('/api/comparisons', json=ids, headers={'Origin': 'https://evil.example'}).status_code == 403
        db.execute('UPDATE reports SET findings=? WHERE id=?', ('not-json', b))
        assert client.post('/api/comparisons', json=ids).status_code == 400
    finally:
        db.execute('DELETE FROM reports WHERE id IN (?,?)', (a,b))


def test_exports_escape_untrusted_content():
    from app import report_comparison
    a, b = report(), report('b', [finding('EVIL')])
    b['findings'][0]['title'] = '<script>alert(1)</script>\n![x](https://evil.example)'
    r = compare(a,b)
    for fmt in ['html', 'md']:
        output = report_comparison.render(r, fmt)
        assert '<script>' not in output
        if fmt == 'md':
            assert '![x](https://evil.example)' not in output
        else:
            assert '<img' not in output
