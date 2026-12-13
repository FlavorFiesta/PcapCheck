"""Compare saved report snapshots conservatively; never reads capture payloads."""
from __future__ import annotations

import copy
import hashlib
import html
import json
import math
import re
from collections import Counter, defaultdict

from .capture_quality import overview

CATEGORIES = {'new': '新出现', 'not_seen': '本次未再命中', 'persistent': '持续存在', 'parallel': '仅并列查看'}
LIMITS = [
    '本次未再命中不等于问题已修复；新出现也不证明故障刚刚发生。',
    '报告记录数不是故障次数；持续存在不证明是同一连接、主机或业务。',
    '抓包点、业务范围未记录；帧号和流编号只在各自抓包中有效。',
    '报告对比及导出未脱敏，分享前请检查文件名、地址和报告内容。',
]
FIELDS = {
    'R01_RETRANS_STORM': [('retrans_count', '重传帧', '帧'), ('tcp_frames', 'TCP 帧', '帧'),
                          ('retrans_ratio', '重传比例', '百分点'), ('streams_affected', '涉及流', '流')],
    'S08_OUT_OF_ORDER': [('out_of_order_frames', '乱序帧', '帧'), ('tcp_frames', 'TCP 帧', '帧'),
                         ('ratio', '乱序比例', '百分点'), ('streams_affected', '涉及流', '流')],
    'S10_DNS_SLOW': [('slow_count', '慢响应对数', '对'), ('total_dns_pairs', 'DNS 配对数', '对'),
                     ('max_delay_sec', '最大延迟', '秒'), ('avg_delay_sec', '慢响应集合平均延迟', '秒')],
    'S11_HANDSHAKE_RTT': [('slow_handshakes', '慢握手数', '次'), ('max_rtt_sec', '最大 RTT', '秒'),
                         ('streams_affected', '涉及流', '流')],
}
RATIOS = {'retrans_ratio': ('retrans_count', 'tcp_frames'), 'ratio': ('out_of_order_frames', 'tcp_frames')}


def _safe(value):
    """JSON-safe copy: corrupt numeric stats remain visibly unknown, never zero."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {str(k): _safe(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_safe(v) for v in value]
    return copy.deepcopy(value)


def _number(value, integer=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        valid = math.isfinite(value) and value >= 0 and (not integer or int(value) == value)
    except (OverflowError, ValueError):
        valid = False
    return value if valid else None


def _metric(stats, key, unit):
    if not isinstance(stats, dict):
        return None
    if key in RATIOS:
        num, den = (_number(stats.get(k), True) for k in RATIOS[key])
        return (num / den) * 100 if num is not None and den and num <= den else None
    return _number(stats.get(key), unit != '秒')


def _groups(rep):
    values = rep.get('findings')
    if not isinstance(values, list):
        raise ValueError('数据不可用：报告 findings 不是有效数组，请重新选择报告。')
    groups = defaultdict(list)
    for value in values:
        if (not isinstance(value, dict) or not isinstance(value.get('rule_id'), str)
                or not re.fullmatch(r'[A-Za-z0-9_.-]{1,128}', value['rule_id'])):
            raise ValueError('数据不可用：报告规则 ID 缺失或非法，不能视为未命中。')
        groups[value['rule_id']].append(_safe(value))
    return groups


def _coverage(rep, key):
    cov = rep.get('coverage')
    value = cov.get(key) if isinstance(cov, dict) else None
    return value if isinstance(value, dict) else {}


def _identity(rep):
    result = {k: _safe(rep.get(k)) for k in ('id', 'capture_id', 'capture_name', 'created_at', 'analysis_mode', 'summary', 'narrative')}
    result['quality_overview'] = overview(rep)
    result['comparison_context'] = _safe(_coverage(rep, 'comparison_context'))
    return result


def compare(a: dict, b: dict) -> dict:
    if a.get('id') == b.get('id'):
        raise ValueError('请选择两个不同报告。')
    ga, gb = _groups(a), _groups(b)
    rule_mode = all(r.get('analysis_mode') == 'rules' and r.get('engine') != 'ai-direct' for r in (a, b))
    ca, cb = (_coverage(r, 'comparison_context') for r in (a, b))
    fingerprint = ca.get('rules_fingerprint')
    import_fingerprint = ca.get('import_fingerprint')
    decoder = ca.get('decoder_version')
    quantitative = bool(rule_mode and ca.get('schema_version') == cb.get('schema_version') == 1
                        and isinstance(fingerprint, str) and re.fullmatch('[0-9a-f]{64}', fingerprint)
                        and fingerprint == cb.get('rules_fingerprint')
                        and isinstance(import_fingerprint, str) and re.fullmatch('[0-9a-f]{64}', import_fingerprint)
                        and import_fingerprint == cb.get('import_fingerprint')
                        and isinstance(decoder, str) and re.fullmatch(r'\d+\.\d+\.\d+(?:[a-zA-Z0-9.+-]*)', decoder)
                        and decoder == cb.get('decoder_version'))
    warnings = list(LIMITS)
    if not rule_mode:
        warnings.insert(0, '包含 AI 或未知分析方式，仅并列查看，不生成规则差异分类或数值差。')
    elif not quantitative:
        warnings.insert(0, '规则指纹、导入指纹或解析器版本未记录、不一致或不可验证：只比较命中集合，指标保留原值。')
    qa, qb = (_coverage(r, 'quality') for r in (a, b))
    for key, label in [('frame_count', '帧数'), ('duration_seconds', '时长'), ('truncated_ratio', '截断率')]:
        av, bv = _number(qa.get(key)), _number(qb.get(key))
        if av is None or bv is None:
            warnings.append(f'{label}：至少一方未记录，不能判断采集范围一致。')
        elif av != bv:
            display = (lambda v: f'{v:.2%}') if key == 'truncated_ratio' else (lambda v: f'{v:.3f} 秒') if key == 'duration_seconds' else str
            warnings.append(f'{label}不同：A={display(av)}，B={display(bv)}；不能据次数变化判定改善。')
    groups = []
    for rule in sorted(ga.keys() | gb.keys()):
        aa, bb = ga[rule], gb[rule]
        category = ('persistent' if aa and bb else 'new' if bb else 'not_seen') if rule_mode else 'parallel'
        metrics = []
        if quantitative and len(aa) == len(bb) == 1:
            for key, label, unit in FIELDS.get(rule, []):
                av, bv = (_metric(side[0].get('stats'), key, unit) for side in (aa, bb))
                delta = bv - av if av is not None and bv is not None else None
                if delta is not None and not math.isfinite(delta):
                    delta = None
                metrics.append(dict(key=key, label=label, unit=unit, a=av, b=bv, delta=delta))
        groups.append(dict(rule_id=rule, category=category, label=CATEGORIES[category], a=aa, b=bb,
                           a_tiers=dict(Counter(str(f.get('tier', 'unknown')) for f in aa)),
                           b_tiers=dict(Counter(str(f.get('tier', 'unknown')) for f in bb)), metrics=metrics))
    return dict(a=_identity(a), b=_identity(b), status='有限可比' if rule_mode else '仅并列查看',
                quantitative=quantitative, warnings=warnings, groups=groups,
                counts=dict(Counter(g['category'] for g in groups)))


def digest(result):
    return hashlib.sha256(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False,
                                     separators=(',', ':')).encode('utf-8')).hexdigest()


def text_lines(result):
    """Shared desktop/export plain text; dynamic content is always literal text."""
    lines = ['报告对比 · B − A', result['status'], '']
    for side in ('a', 'b'):
        r = result[side]
        lines += [f"{side.upper()}：{r.get('capture_name') or '原抓包未记录'}",
                  f"报告 ID：{r['id']}；捕获 ID：{r['capture_id']}；时间：{r['created_at']}；方式：{r['analysis_mode']}"]
        lines += [f"{v['label']}：{v['value']}" for v in r['quality_overview']['metrics']]
        lines += [json.dumps(r['comparison_context'], ensure_ascii=False)]
        if r.get('summary'): lines.append('保存的摘要：' + str(r['summary']))
        if r.get('narrative'): lines.append('保存的 AI 文字（未作语义比较）：' + str(r['narrative']))
    lines += ['', '比较限制', *result['warnings'], '', '分组明细']
    if not result['groups']:
        lines.append('两份报告均没有规则记录；不代表网络健康。')
    for group in result['groups']:
        lines += ['', f"{group['label']} · {group['rule_id']}"]
        for side in ('a', 'b'):
            lines.append(f"{side.upper()} 报告记录数：{len(group[side])}；等级分布：{json.dumps(group[side+'_tiers'], ensure_ascii=False)}")
            lines.extend(json.dumps(f, ensure_ascii=False, indent=2) for f in group[side])
        for m in group['metrics']:
            lines.append(f"{m['label']}：A={m['a'] if m['a'] is not None else '未记录'}；B={m['b'] if m['b'] is not None else '未记录'}；B−A={m['delta'] if m['delta'] is not None else '不可比较'} {m['unit']}")
    return lines


def render(result, format):
    text = '\n'.join(text_lines(result))
    if format == 'html':
        return ("<!doctype html><html lang='zh-CN'><meta charset='utf-8'><title>报告对比</title>"
                "<style>body{max-width:1100px;margin:32px auto;padding:16px;font:16px/1.6 sans-serif}"
                "pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}</style><h1>报告对比</h1><pre>"
                + html.escape(text) + '</pre></html>')
    if format == 'md':
        # Numeric entities keep every untrusted punctuation literal in Markdown/HTML renderers.
        safe = ''.join(f'&#{ord(c)};' if c in '<>&\\`*_{}[]()#+-.!|~' else c for c in text)
        return '# 报告对比\n\n' + safe
    raise ValueError('format 仅支持 html 或 md')
