"""Report presentation must preserve raw evidence while formatting known units."""
import json
from uuid import uuid4

from app import db
from app.api import reports


def report_fixture(stats, rule='R07_ZERO_WINDOW'):
    capture_id, report_id = uuid4().hex, uuid4().hex
    finding = {'rule_id': rule, 'tier': 'potential', 'title': '合成提示',
               'stats': stats, 'evidence_frames': [7], 'suggestion': '核对原始证据'}
    raw = json.dumps([finding], ensure_ascii=False)
    db.execute('INSERT INTO captures(id,name,path,status) VALUES (?,?,?,?)',
               (capture_id, '合成样本', 'synthetic.pcap', 'ready'))
    db.execute('INSERT INTO reports(id,capture_id,findings,analysis_mode) VALUES (?,?,?,?)',
               (report_id, capture_id, raw, 'rules'))
    return report_id, capture_id, raw


def test_report_detail_and_history_present_missing_and_real_zero_without_rewriting_snapshot():
    rid, cid, raw = report_fixture({'zero_window_frames': 0, 'duration_sec': None,
                                    'future_counter': {'nested': '<script>alert(1)</script>'}})
    for rep in (reports.report_detail(rid), reports.list_reports(cid)['reports'][0]):
        finding = rep['findings'][0]
        assert 'display_stats' in finding, 'Missing shared statistic presentation'
        shown = {item['key']: item for item in finding['display_stats']}
        assert shown['zero_window_frames']['label'] == '零窗口帧数'
        assert shown['zero_window_frames']['value'] == '0 帧'
        assert shown['duration_sec']['value'] == '未记录'
        assert 'future_counter' in shown and '<script>' in shown['future_counter']['value']
        assert finding['stats']['duration_sec'] is None
        assert finding['evidence_frames'] == [7]
    assert db.query_one('SELECT findings FROM reports WHERE id=?', (rid,))['findings'] == raw


def test_known_ratio_and_byte_rate_keep_their_units_and_raw_values():
    rid, _, _ = report_fixture({'retrans_ratio': 0.125, 'avg_bytes_per_sec': 125000,
                                'max_delay_sec': .0004}, 'R01_RETRANS_STORM')
    finding = reports.report_detail(rid)['findings'][0]
    assert 'display_stats' in finding
    shown = {item['key']: item['value'] for item in finding['display_stats']}
    assert shown == {'retrans_ratio': '12.50%', 'avg_bytes_per_sec': '125,000 字节/秒',
                     'max_delay_sec': '0.0004 秒'}
    assert finding['stats']['retrans_ratio'] == .125


def test_exports_use_same_human_values_and_html_escapes_unknown_content():
    rid, _, _ = report_fixture({'duration_sec': None, 'window_full_frames': 5,
                               '<bad>': '<img src=x onerror=alert(1)>'})
    rep = reports.report_detail(rid)
    md = reports._report_markdown(rep, None)
    html = reports._report_html(rep, None)
    for output in (md, html):
        assert '窗口占满帧数' in output and '5 帧' in output and '未记录' in output
        assert 'window_full_frames' in output  # technical identity retained
    assert '<img src=x' not in html and '&lt;img src=x' in html


def test_invalid_numeric_measurement_is_not_presented_as_a_real_number():
    rid, _, _ = report_fixture({'duration_sec': float('inf'), 'retrans_ratio': float('nan')})
    finding = reports.report_detail(rid)['findings'][0]
    assert 'display_stats' in finding
    assert all(item['value'] == '未记录' for item in finding['display_stats'])


def test_ambiguous_ratio_does_not_get_a_protocol_specific_label():
    rid, _, _ = report_fixture({'ratio': .2, 'future': False}, 'UNKNOWN_RULE')
    finding = reports.report_detail(rid)['findings'][0]
    assert 'display_stats' in finding
    shown = {item['key']: item for item in finding['display_stats']}
    assert shown['ratio']['label'] == 'ratio' and shown['ratio']['value'] == '0.2'
    assert shown['future']['value'] == '否'


def test_labels_explain_real_rule_population_instead_of_whole_capture():
    from app.rules.base import RuleContext
    from app.rules.s10_dns_slow import check as dns
    from app.rules.p13_bandwidth import check as bandwidth
    from app.rules.coverage_expansion import ipv6_neighbor_timeout
    from app.report_presentation import display_stats
    frames = [dict(no=i+1, ts=t, stream=1, analysis=['dns_qname=example.test'] + (['dns_resp'] if i%2 else []))
              for i,t in enumerate([0,2,3,3.1])]
    finding=dns(RuleContext('test', {}, frames))
    shown={x['key']:x for x in display_stats(finding.to_dict())}
    assert finding.stats['avg_delay_sec']==2 and finding.stats['total_dns_pairs']==2
    assert '慢响应' in shown['avg_delay_sec']['label']
    frames=[dict(no=1,ts=0,length=1)] + [dict(no=i,ts=i,length=12500000) for i in range(10,20)] + [dict(no=100,ts=100,length=1)]
    finding=bandwidth(RuleContext('test', {}, frames))
    shown={x['key']:x for x in display_stats(finding.to_dict())}
    assert finding.stats['sustain_sec']==10
    assert '达阈值' in shown['sustain_sec']['label'] and '该区间' in shown['avg_bytes_per_sec']['label']
    frames=[dict(no=i+1,ts=i,src=src,analysis=['icmpv6_type=135','nd_target=fe80::99']) for i,src in enumerate(['fe80::1','fe80::1','fe80::2','fe80::2'])]
    frames.append(dict(no=5,ts=100,analysis=[]))
    finding=ipv6_neighbor_timeout(RuleContext('test', {}, frames))
    assert finding.stats['targets']==2
    assert '源—目标组合' in display_stats(finding.to_dict())[0]['label']
