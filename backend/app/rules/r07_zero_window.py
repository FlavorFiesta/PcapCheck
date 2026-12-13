# -*- coding: utf-8 -*-
"""R07: confirm repeated zero-window observations, not an application root cause.

Window-full is a separate hint. Thresholds apply within one stream/direction;
event span is never described as uninterrupted downtime.
"""
from __future__ import annotations

from collections import defaultdict
import math

from ..rules.base import Finding, RuleContext, cap_evidence, tagged
from ..rules.registry import register
from ..rules import thresholds as th


def _event_span(frames):
    """Unknown timestamps cannot establish a threshold or a complete event span."""
    if not frames:
        return None
    times = []
    for frame in frames:
        ts = frame.get('ts')
        if ('capture_timestamp_unknown' in (frame.get('analysis') or [])
                or isinstance(ts, bool) or not isinstance(ts, (int, float))):
            return None
        try:
            if not math.isfinite(ts):
                return None
            times.append(float(ts))
        except OverflowError:
            return None
    span = max(times) - min(times)
    return span if math.isfinite(span) else None


@register("R07_ZERO_WINDOW")
def check(ctx: RuleContext):
    groups = defaultdict(list)
    for frame in ctx.frames:
        if frame.get('stream') is None or not frame.get('src') or not frame.get('dst'):
            continue  # Missing connection identity cannot establish a shared threshold.
        key = tuple(frame.get(k) for k in ('stream', 'src', 'sport', 'dst', 'dport'))
        groups[key].append(frame)
    results = []
    for key, frames in groups.items():
        zw, wf = tagged(frames, 'zero_window'), tagged(frames, 'window_full')
        zero_span = _event_span(zw)
        confirmed = len(zw) >= th.R07_ZERO_WINDOW_MIN or (
            len(zw) >= 2 and zero_span is not None and zero_span >= th.R07_MIN_DURATION_SEC)
        if not confirmed and len(wf) < th.R07_WINDOW_FULL_MIN:
            continue
        evidence = sorted(zw if confirmed else wf, key=lambda f: f['no'])
        span = zero_span if confirmed else _event_span(wf)
        results.append(Finding(
            rule_id='R07_ZERO_WINDOW', tier='confirmed' if confirmed else 'potential',
            title='TCP 重复零窗口通告' if confirmed else 'TCP 窗口占满提示：需核验流控影响',
            evidence_frames=cap_evidence(evidence),
            stats={'zero_window_frames': len(zw), 'window_full_frames': len(wf),
                   'duration_sec': round(span, 3) if span is not None else None,
                   'streams_affected': 1, 'sample_streams': [key[0]]},
            suggestion=(
                '已观察到同一连接方向重复通告零窗口；这证明接收端要求暂停发送，不能单独确诊应用故障。'
                if confirmed else
                'Window Full 不等于接收端通告零窗口，也不能单独证明应用处理不足。'
            ) + ('事件时间不完整或无效，无法计算跨度。' if span is None else '')
            + '首末事件时间差不代表连续停顿；结合窗口更新、业务耗时与接收端资源、日志核验，避免仅凭此提示扩容或调整缓冲。',
        ))
    return results or None
