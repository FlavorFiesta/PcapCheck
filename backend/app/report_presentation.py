"""Read-only display metadata; never changes stored findings or rule semantics."""
from __future__ import annotations

import json
import math
from decimal import Decimal


# Explicit units: never guess that an unknown count/ratio has known semantics.
FIELDS = {
    'evidence_count': ('匹配证据总数', '帧'), 'icmp_codes': ('地址族 / 类型 / 代码', ''),
    'arp_pairs': ('未见应答的源和目标组合', '个'), 'directions': ('涉及无线方向', '个'),
    'max_retry_ratio': ('最高无线重试比例', '%'), 'missing_sequences': ('缺失序号数', '个'),
    'max_loss_ratio': ('最大区间丢失比例', '%'), 'max_ack_run': ('最高重复确认编号', ''),
    'reversals': ('相邻帧时间回退', '次'), 'max_reversal_sec': ('最大回退时间', '秒'),
    'retrans_count': ('重传帧数', '帧'), 'tcp_frames': ('TCP 帧数', '帧'),
    'retrans_ratio': ('重传比例', '%'), 'streams_affected': ('涉及连接数', '条'),
    'sample_streams': ('连接编号样例', ''), 'rst_frames': ('RST 帧数', '帧'),
    'rst_from_server': ('服务端 RST', '帧'), 'rst_from_client': ('客户端 RST', '帧'),
    'fin_frames': ('FIN 帧数', '帧'), 'fin_from': ('发出 FIN 的一方', ''),
    'failed_queries': ('失败查询数', '次'), 'rcode_2_servfail': ('SERVFAIL 响应', '次'),
    'rcode_3_nxdomain': ('NXDOMAIN 响应', '次'), 'sample_names': ('域名样例', ''),
    'alert_count': ('TLS 告警数', '条'), 'desc_counts': ('告警类型计数', ''),
    'desc_meanings': ('告警类型说明', ''), 'conflict_frames': ('冲突相关帧数', '帧'),
    'ip': ('IP 地址', ''), 'mac_count': ('MAC 地址数', '个'), 'macs': ('MAC 地址及宣告帧数', ''),
    'nak_count': ('NAK 报文数', '条'), 'decline_count': ('DECLINE 报文数', '条'),
    'nak_servers': ('NAK 来源及计数', ''), 'zero_window_frames': ('零窗口帧数', '帧'),
    'window_full_frames': ('窗口占满帧数', '帧'), 'duration_sec': ('事件时间跨度', '秒'),
    'out_of_order_frames': ('乱序帧数', '帧'),
    'icmp_frag_needed_count': ('需要分片反馈数', '条'), 'reporters': ('反馈来源', ''),
    'slow_count': ('慢响应数', '次'), 'max_delay_sec': ('最大响应延迟', '秒'),
    'avg_delay_sec': ('慢响应平均延迟（仅超阈值样本）', '秒'), 'total_dns_pairs': ('DNS 问答对数', '对'),
    'samples': ('报文样例', ''), 'slow_handshakes': ('慢握手数', '次'),
    'max_rtt_sec': ('最大握手 RTT', '秒'), 'count_5xx': ('HTTP 5xx 响应数', '次'),
    'codes': ('状态码明细', ''), 'sustain_sec': ('最长连续达阈值时长（按秒桶）', '秒'),
    'avg_bytes_per_sec': ('该区间平均速率', '字节/秒'),
    'max_bytes_per_sec': ('该区间峰值速率', '字节/秒'),
    'threshold_mbps': ('速率阈值', 'Mbps'), 'window_start_sec': ('区间起点（相对首帧）', '秒'),
    'max_window_ratio': ('最高窗口重传比例', '%'), 'window_frames': ('统计窗口大小', '帧'),
    'overall_ratio': ('整体重传比例', '%'), 'rtp_frames': ('RTP 帧数', '帧'),
    'direction': ('媒体方向', ''), 'stream': ('连接编号', ''), 'ssrcs': ('RTP 同步源', ''),
    'malformed_frames': ('畸形帧数', '帧'), 'sample_messages': ('专家信息样例', ''),
    'unconsumed_warn_error_frames': ('待复核告警帧数', '帧'), 'severity': ('告警级别计数', ''),
    'syn_frames': ('SYN 帧数', '帧'), 'transactions': ('未应答事务数', '个'),
    'discover_no_offer': ('未见 OFFER 的事务', '个'), 'request_no_ack': ('未见 ACK 的事务', '个'),
    'targets': ('未见通告的源—目标组合数', '个'), 'messages': ('反馈报文数', '条'),
    'truncated_frames': ('截断帧数', '帧'), 'errors': ('错误响应数', '条'),
    'responses': ('异常响应数', '条'), 'sample_codes': ('错误码样例', ''),
}


def _value(value, unit):
    if value is None:
        return '未记录'
    if isinstance(value, bool):
        return '是' if value else '否'
    if isinstance(value, (int, float)):
        try:
            if not math.isfinite(value):
                return '未记录'
        except OverflowError:
            return '未记录'
        if unit == '%':
            return f'{Decimal(str(value)) * 100:.2f}%'
        number = f'{value:,}' if isinstance(value, int) else str(value)
        return f'{number} {unit}' if unit else number
    if isinstance(value, (dict, list, tuple)):
        try:
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        except (ValueError, TypeError):
            return '未记录'
    return str(value)


def display_stats(finding):
    stats = finding.get('stats')
    if not isinstance(stats, dict):
        return []
    result = []
    for key, value in stats.items():
        label, unit = FIELDS.get(key, (str(key), ''))
        if key == 'ratio' and finding.get('rule_id') == 'S08_OUT_OF_ORDER':
            label, unit = '乱序比例', '%'
        result.append({'key': str(key), 'label': label, 'value': _value(value, unit)})
    return result


def present_findings(findings):
    if not isinstance(findings, list):
        return findings
    return [{**item, 'display_stats': display_stats(item)} if isinstance(item, dict) else item
            for item in findings]
