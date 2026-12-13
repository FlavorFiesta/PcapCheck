"""Local, report-time observations; never a network-health score."""
from __future__ import annotations

import json
import math
from contextlib import closing
from datetime import datetime, timezone

from . import db


LIMITATIONS = [
    '仅凭本次抓包无法确认双向流量完整性、抓包点或驱动丢包情况；请结合观察点和双端抓包核验。',
    '未命中规则不等于网络健康；加密载荷、未覆盖协议及抽样范围外的报文可能无法判定。',
]


def _finite(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if math.isfinite(value) else None


def snapshot(frames, mode: str, analyzed_frames: int) -> dict:
    """Consume an iterable once; AI uses a streaming DB scan, not its 200-frame sample."""
    total = checked = truncated = timed = 0
    first = last = None
    for frame in frames:
        total += 1
        tags = frame.get('analysis')
        if not isinstance(tags, list):
            tags = []
        # Older positive tags prove a truncation observation; absence proves nothing.
        if 'capture_length_checked' in tags or 'capture_truncated' in tags:
            checked += 1
            truncated += int('capture_truncated' in tags)
        ts = _finite(frame.get('ts'))
        if ts is not None and 'capture_timestamp_unknown' not in tags:
            timed += 1
            first = ts if first is None else min(first, ts)
            last = ts if last is None else max(last, ts)
    complete_time = bool(total) and timed == total
    return {
        'version': 1, 'frame_count': total, 'mode': mode,
        'analyzed_frames': analyzed_frames,
        'first_ts': first if complete_time else None,
        'last_ts': last if complete_time else None,
        'duration_seconds': _finite(last - first) if complete_time else None,
        'length_checked_frames': checked,
        'truncated_frames': truncated if checked else None,
        'truncated_ratio': truncated / total if total and checked == total else None,
    }


def from_capture(capture_id: str, mode: str, analyzed_frames: int) -> dict:
    def frames():
        with closing(db._conn().execute(
                'SELECT ts,analysis FROM frames WHERE capture_id=?', (capture_id,))) as cursor:
            for row in cursor:
                try:
                    tags = json.loads(row['analysis'] or 'null')
                except (ValueError, TypeError):
                    tags = None
                yield {'ts': row['ts'], 'analysis': tags}
    return snapshot(frames(), mode, analyzed_frames)


def _time(value):
    value = _finite(value)
    if value is None:
        return '未记录'
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', ' UTC')
    except (ValueError, OverflowError, OSError):
        return '未记录'


def overview(report: dict) -> dict:
    """One presentation contract for desktop, web and offline exports. No DB writes/scans."""
    coverage = report.get('coverage')
    quality = coverage.get('quality') if isinstance(coverage, dict) else None
    notices = list(LIMITATIONS)
    quality = quality if isinstance(quality, dict) and quality.get('version') == 1 else {}
    total = quality.get('frame_count')
    count = quality.get('truncated_frames')
    checked = quality.get('length_checked_frames')
    ratio = _finite(quality.get('truncated_ratio'))
    duration = _finite(quality.get('duration_seconds'))
    analyzed = quality.get('analyzed_frames')
    mode = quality.get('mode')
    scope = '未记录'
    if mode in ('rules', 'ai_direct') and analyzed is not None and total is not None:
        scope = (f'本地规则全量：{analyzed} / {total} 帧（已索引帧）' if mode == 'rules' and analyzed == total and total > 0
                 else f'本地规则：{analyzed} / {total} 帧（已索引帧）' if mode == 'rules'
                 else f'AI 摘要抽样：{analyzed} / {total} 帧；未运行本地规则')
    if not quality:
        notices.insert(0, '此历史报告未保存质量快照；如需完整统计，请使用当前版本重新导入并诊断。')
    elif ratio is None:
        notices.insert(0, f'长度检测仅记录 {checked} / {total} 帧；无法计算全量截断比例，需重新导入补齐。')
    if isinstance(coverage, dict) and coverage.get('incomplete_rule_inputs'):
        notices.insert(0, '导入版本不同或未知，部分新规则可能缺少字段。请重新导入原文件后诊断。')
    if count:
        notices.append('存在截断帧：建议检查 snaplen 并按完整长度重新抓包，再判断应用协议问题。')
    return {'metrics': [
        {'label': '时间范围', 'value': f"{_time(quality.get('first_ts'))} → {_time(quality.get('last_ts'))}" if quality else '未记录'},
        {'label': '抓包时长', 'value': f'{duration:.3f} 秒' if duration is not None else '未记录'},
        {'label': '已索引总帧数', 'value': str(total) if total is not None else '未记录'},
        {'label': '截断帧', 'value': (f'{count} 帧' + ('（仅已检测部分）' if ratio is None else '')) if count is not None else '未记录'},
        {'label': '全量截断比例', 'value': f'{ratio:.2%}' if ratio is not None else '未记录'},
        {'label': '分析范围', 'value': scope},
    ], 'notices': notices}
