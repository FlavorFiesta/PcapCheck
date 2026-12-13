"""R07 must distinguish observed receive-zero windows from window-full hints."""
import pytest

from app.rules.base import RuleContext
from app.rules.r07_zero_window import check


def frame(no, tag, ts=None, stream=1, reverse=False):
    return dict(no=no, ts=no / 10 if ts is None else ts, stream=stream,
                src='192.0.2.2' if reverse else '192.0.2.1',
                dst='192.0.2.1' if reverse else '192.0.2.2',
                sport=80 if reverse else 12345, dport=12345 if reverse else 80,
                analysis=['tcp', tag])


def findings(frames):
    value = check(RuleContext('synthetic', {}, frames))
    return value if isinstance(value, list) else [value] if value else []


def test_window_full_without_zero_window_is_only_a_hint():
    result = findings([frame(n, 'window_full') for n in range(1, 7)])
    assert result and all(f.tier == 'potential' for f in result)
    assert all('零窗口持续' not in f.title for f in result)
    assert result[0].stats['zero_window_frames'] == 0


def test_window_full_cannot_promote_one_zero_window_to_confirmed():
    result = findings([frame(1, 'zero_window', 0)] +
                      [frame(n, 'window_full', 10+n) for n in range(2, 8)])
    assert result and all(f.tier != 'confirmed' for f in result)


def test_unrelated_streams_do_not_accumulate_zero_window_threshold():
    result = findings([frame(n, 'zero_window', n*5, stream=n) for n in range(1, 4)])
    assert not any(f.tier == 'confirmed' for f in result)


def test_opposite_directions_do_not_accumulate_zero_window_threshold():
    result = findings([frame(1, 'zero_window'), frame(2, 'zero_window'),
                       frame(3, 'zero_window', reverse=True)])
    assert not any(f.tier == 'confirmed' for f in result)


def test_repeated_zero_window_confirms_observation_not_application_root_cause():
    result = findings([frame(n, 'zero_window') for n in range(1, 4)])
    assert len(result) == 1 and result[0].tier == 'confirmed'
    assert '处理不过来' not in result[0].title
    assert result[0].stats['zero_window_frames'] == 3
    assert result[0].evidence_frames == [1, 2, 3]


def test_window_full_span_does_not_extend_zero_window_observation_span():
    result = findings([frame(1, 'zero_window', 0), frame(2, 'zero_window', .1),
                       frame(3, 'window_full', 10)])
    assert not any(f.tier == 'confirmed' for f in result)


def test_zero_window_time_span_uses_same_direction_and_positive_time_range():
    result = findings([frame(1, 'zero_window', 5), frame(2, 'zero_window', 1)])
    assert result and result[0].tier == 'confirmed'
    assert result[0].stats['duration_sec'] == 4


def test_unknown_parser_timestamp_cannot_trigger_time_threshold():
    from app.tshark_service import parse_ek_layers
    layers = {'frame_number': ['1'], 'frame_len': ['60'], 'frame_cap_len': ['60'],
              'ip_src': ['192.0.2.1'], 'ip_dst': ['192.0.2.2'],
              'tcp_srcport': ['12345'], 'tcp_dstport': ['80'], 'tcp_stream': ['1'],
              'tcp_analysis_zero_window': ['1']}
    unknown = parse_ek_layers(layers)
    assert 'capture_timestamp_unknown' in unknown['analysis']
    assert not findings([unknown, frame(2, 'zero_window', 100.1)])


@pytest.mark.parametrize('tag,count,tier', [('zero_window', 3, 'confirmed'), ('window_full', 5, 'potential')])
@pytest.mark.parametrize('bad', [None, float('nan'), float('inf'), True, 'bad', 'unknown', 'overflow'])
def test_missing_or_invalid_time_does_not_invent_event_span(tag, count, tier, bad):
    frames = [frame(n, tag, n*100.0) for n in range(1, count+1)]
    frames[0]['ts'] = 0 if bad == 'unknown' else bad
    if bad == 'unknown':
        frames[0]['analysis'].append('capture_timestamp_unknown')
    if bad == 'overflow':
        frames[0]['ts'], frames[1]['ts'] = -1e308, 1e308
    result = findings(frames)
    assert len(result) == 1 and result[0].tier == tier
    assert result[0].stats['duration_sec'] is None


def test_valid_epoch_zero_is_preserved():
    result = findings([frame(1, 'zero_window', 0), frame(2, 'zero_window', 4)])
    assert result[0].tier == 'confirmed' and result[0].stats['duration_sec'] == 4
