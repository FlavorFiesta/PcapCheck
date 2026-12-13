"""Field-based observations and per-flow checks for the 50-rule engine."""
from __future__ import annotations

from collections import defaultdict, deque
from ipaddress import IPv4Address
import math

from . import thresholds as th
from .base import Finding, RuleContext, cap_evidence, tag_value
from .registry import register

_RULES = {
    "S27": ("S27_DNS_REFUSED", "DNS 服务器拒绝处理查询",
            "核对查询来源、目标解析器和递归权限。先判断该访问是否符合内部分域策略，再对照解析器日志。"),
    "P28": ("P28_DNS_TRUNCATED", "UDP DNS 应答设置截断标志",
            "按域名、类型与时间查找后续 TCP 查询或完整应答，核对最终是否解析成功及实际等待时间。"),
    "S29": ("S29_DNS_FORMERR", "DNS 返回请求格式错误",
            "对照同一事务的查询和响应，检查问题区、扩展选项与转发前后的差异，查看后续简化查询能否成功。"),
    "S30": ("S30_DEST_UNREACHABLE", "收到目标不可达反馈",
            "展开错误帧引用的原始头部，核对实际业务端点、端口和返回设备，再分别检查路由、服务监听或策略日志。"),
    "P31": ("P31_HOP_LIMIT", "收到转发跳数耗尽反馈",
            "区分主动路径测量与真实业务，核对被引用的原始请求。怀疑环路时比较连续采集点的下一跳和跳数变化。"),
    "S32": ("S32_ARP_NO_REPLY", "重复 ARP 请求后未见应答",
            "对照同一广播域的双向抓包、网关邻居表与终端路由，确认目标地址应由哪台设备回应。"),
    "P33": ("P33_HTTP_FORBIDDEN", "HTTP 请求被拒绝访问",
            "先区分主页面、资源或接口，结合访问日志确定是入口代理还是业务服务返回拒绝，按原授权身份核对预期权限。"),
    "P34": ("P34_HTTP_RATE_LIMIT", "HTTP 服务返回限流提示",
            "对照服务端计数窗口、响应中的等待提示和客户端重试时间，确认限制范围及退避是否生效。"),
    "S35": ("S35_PROXY_CHALLENGE", "同一连接反复收到代理认证挑战",
            "核对应用运行身份、代理认证方式和代理日志。确认最后能否建立隧道或取得业务响应，排查时不要复制认证头。"),
    "P36": ("P36_HTTP_SLOW", "HTTP 请求响应间隔偏长",
            "检查对应请求帧与响应帧、请求体大小、代理排队和应用处理日志。按同类接口的正常耗时做对照。"),
    "S37": ("S37_DHCPV6_STATUS", "DHCPv6 返回地址或前缀分配异常",
            "核对客户端请求的地址或前缀类型、中继所在链路、租约数据库与可用分配范围，检查后续是否取得有效配置。"),
    "S38": ("S38_EAP_FAILURE", "EAP 交换返回失败",
            "对齐客户端、接入设备和认证服务器的时间，核对认证方法、证书状态和策略结果，确认之后是否重新认证成功。"),
    "S39": ("S39_RADIUS_REJECT", "RADIUS 返回访问拒绝",
            "在接入设备与认证服务之间配对请求和应答，再对照授权日志确认策略原因。报告不采集用户口令或认证属性。"),
    "S40": ("S40_WLAN_ASSOC_DENIED", "无线关联响应状态非零",
            "按终端和目标接入点匹配请求与应答，核对接入能力、临时负载与控制器日志，确认是否随后在其他接入点成功。"),
    "P41": ("P41_WLAN_RETRIES", "同一无线方向重试占比偏高",
            "核对采集位置、信道及接入点重试统计，再对照同一时段的应用延时和传输层确认。"),
    "S42": ("S42_SIP_MEDIA_REJECT", "SIP 会话描述或媒体能力被拒绝",
            "对照提议与响应，核查媒体类型、编码集合、会话描述和中继协商日志。按对话时间判断后续是否重新协商成功。"),
    "S43": ("S43_SIP_REGISTER_DENIED", "SIP 注册收到拒绝或地址未找到",
            "核查注册域、服务路由、终端配置与授权记录。按序号观察后续刷新是否成功，核对原绑定是否仍然有效。"),
    "P44": ("P44_RTP_SEQUENCE_GAPS", "RTP 序号存在未补齐的缺口",
            "按证据帧检查缺口两端，结合接收报告、发送端记录和镜像丢弃计数复核。跨转码设备时需先确认序号是否重写。"),
    "P45": ("P45_RTCP_LOSS", "RTCP 接收报告提示较高区间丢失",
            "展开报告块核对被报告的同步源、统计区间与扩展最高序号，再比较相邻报告和接收端播放丢弃计数。"),
    "S46": ("S46_BGP_NOTIFICATION", "BGP 通知报告协议错误",
            "定位发送通知的一方，结合前序消息及两端邻居日志核对首次异常、会话重连与业务路由恢复时间。"),
    "P47": ("P47_IPV4_CE", "IPv4 报文出现拥塞经历标记",
            "对照队列标记计数、业务发送速率和反向反馈，确认标记从哪一段开始出现。隧道内外层应分别核实。"),
    "S48": ("S48_BFD_DOWN", "BFD 报告检测超时或转发异常",
            "核对双方协商间隔、实收间隔及本地处理负载，比较路由切换与业务中断的时间。区分会话检测和物理端口状态。"),
    "P49": ("P49_TCP_ACK_TRAIN", "TCP 重复确认连续出现",
            "检查对应方向的原始序号、累计确认进展与选择性确认范围。结合发送端重传和接收端迟到情况确认是否存在真实缺口。"),
    "U50": ("U50_TIME_REVERSAL", "抓包帧时间明显回退",
            "核对文件合并顺序、不同采集接口的时间来源与同步记录。解释延迟、重试和超时结果前，先核实受影响的时间窗口。"),
}


def _finding(short, frames, **metrics):
    unique = {f["no"]: f for f in frames}
    if not unique:
        return None
    rid, title, suggestion = _RULES[short]
    tier = "suspect" if short.startswith("S") else "potential"
    evidence = cap_evidence([unique[n] for n in sorted(unique)])
    return Finding(rid, tier, title, evidence, {"evidence_count": len(unique), **metrics}, suggestion)


def _index(ctx: RuleContext):
    # Build only once per run. Do not duplicate all tags on large TCP captures.
    if ctx.observations is not None:
        return ctx.observations
    index = defaultdict(list)
    for f in ctx.frames:
        tags = f.get("analysis") or []
        if "malformed" in tags or "capture_truncated" in tags:
            continue
        quoted = any(t.startswith(("icmp=", "icmpv6_type=")) for t in tags)
        for tag in tags:
            if tag.startswith("obs."):
                key, _, value = tag[4:].partition("=")
                index[key].append((f, value))
            elif not quoted and tag.startswith("dns_rcode=") and "dns_resp" in tags:
                index["dns_rcode"].append((f, tag.split("=", 1)[1]))
            elif not quoted and tag.startswith("http_code="):
                index["http_code"].append((f, tag.split("=", 1)[1]))
    ctx.observations = index
    return index


def _numeric(ctx, field):
    for frame, value in _index(ctx)[field]:
        try:
            yield frame, int(value)
        except ValueError:
            continue


def _codes(short, field, accepted):
    @register(_RULES[short][0])
    def check(ctx):
        matches = [(f, v) for f, v in _numeric(ctx, field) if v in accepted]
        if matches:
            return _finding(short, (f for f, _ in matches), codes=sorted({v for _, v in matches})[:10])


_codes("S27", "dns_rcode", {5})
_codes("P28", "dns_tc", {1})
_codes("S29", "dns_rcode", {1})
_codes("P33", "http_code", {403})
_codes("P34", "http_code", {429})
_codes("S37", "dhcpv6", {2, 3, 4, 6})
_codes("S38", "eap", {4})
_codes("S39", "radius", {3})
_codes("S40", "assoc_status", range(1, 65535))
_codes("S42", "sip_invite", {415, 488, 606})
_codes("S43", "sip_register", {403, 404})
_codes("S46", "bgp_error", {1, 2, 3, 4, 5, 7})
_codes("P47", "ecn", {3})
_codes("S48", "bfd_down", {1, 2, 4, 5})


def _icmp(ctx, short, accepted):
    matches = [(f, code) for f, code in _index(ctx)["icmp"] if code in accepted]
    return _finding(short, (f for f, _ in matches), icmp_codes=sorted({c for _, c in matches}))


@register("S30_DEST_UNREACHABLE")
def unreachable(ctx):
    return _icmp(ctx, "S30", {f"4/3/{i}" for i in (0, 1, 2, 3, 9, 10, 13)}
                 | {f"6/1/{i}" for i in range(7)})


@register("P31_HOP_LIMIT")
def hop_limit(ctx):
    return _icmp(ctx, "P31", {"4/11/0", "6/3/0"})


def _ts(f):
    ts = f.get("ts")
    if (isinstance(ts, (int, float)) and math.isfinite(ts)
            and "capture_timestamp_unknown" not in (f.get("analysis") or [])):
        return ts
    return None


@register("S32_ARP_NO_REPLY")
def arp_pending(ctx):
    pending = defaultdict(deque)
    for f, scope in _index(ctx)["arp_scope"]:
        sender = tag_value(f, "arp_sender")
        if not sender or "|" not in sender:
            continue
        src, mac = sender.split("|", 1)
        dst = f.get("dst")
        if not mac or mac == "?" or src == dst or not dst or src != f.get("src"):
            continue
        try:
            if not int(IPv4Address(src)) or not int(IPv4Address(dst)):
                continue
        except ValueError:
            continue
        opcode = tag_value(f, "arp_op")
        if opcode == "2":
            pending.pop((scope, dst, src), None)
        elif opcode == "1" and _ts(f) is not None:
            group = pending[scope, src, dst]
            if group and (_ts(f) < _ts(group[-1]) or sender != tag_value(group[-1], "arp_sender")):
                group.clear()
            while group and _ts(f) - _ts(group[0]) > th.S32_WINDOW_SEC:
                group.popleft()
            group.append(f)
    if not pending:
        return None
    end = _ts(ctx.frames[-1])
    if end is None:
        return None
    missed = [g for g in pending.values() if len(g) >= th.S32_REQUESTS
              and _ts(g[-1]) - _ts(g[0]) >= th.S32_MIN_SPAN_SEC
              and end - _ts(g[-1]) >= th.S32_WAIT_SEC]
    return _finding("S32", (f for g in missed for f in g), arp_pairs=len(missed))


@register("S35_PROXY_CHALLENGE")
def proxy_challenges(ctx):
    runs = defaultdict(list)
    for f, code in _numeric(ctx, "http_code"):
        stream = f.get("stream")
        if stream is None or "tcp" not in f.get("analysis", []):
            continue
        if code == 407:
            runs[stream].append(f)
        elif 200 <= code < 600:
            runs.pop(stream, None)
    affected = [run for run in runs.values() if len(run) >= th.S35_CHALLENGES]
    return _finding("S35", (f for run in affected for f in run), streams_affected=len(affected))


@register("P36_HTTP_SLOW")
def slow_response(ctx):
    slow = []
    for f, seconds in _index(ctx)["http_seconds"]:
        try:
            delay = float(seconds)
            status = int(tag_value(f, "http_code") or "")
        except ValueError:
            continue
        if math.isfinite(delay) and delay >= th.P36_RESPONSE_SEC and 200 <= status < 600:
            slow.append((f, delay))
    if slow:
        return _finding("P36", (f for f, _ in slow), max_delay_sec=max(d for _, d in slow))


@register("P41_WLAN_RETRIES")
def wireless_retry(ctx):
    groups = defaultdict(list)
    totals = defaultdict(int)
    for f, observation in _index(ctx)["wifi"]:
        pair, _, retry = observation.rpartition("/")
        if pair and retry in ("0", "1"):
            totals[pair] += 1
            if retry == "1":
                groups[pair].append(f)
    affected = [p for p, retries in groups.items() if totals[p] >= th.P41_MIN_FRAMES
                and len(retries) / totals[p] >= th.P41_RETRY_RATIO]
    if affected:
        return _finding("P41", (f for p in affected for f in groups[p]), directions=len(affected),
                        max_retry_ratio=max(len(groups[p]) / totals[p] for p in affected))


@register("P44_RTP_SEQUENCE_GAPS")
def sequence_gaps(ctx):
    segments = {}
    evidence = []
    missing = 0

    def finish(seen):
        if len(seen) < th.P44_MIN_SEQUENCES:
            return 0
        ordered = sorted(seen)
        gaps = [(a, b) for a, b in zip(ordered, ordered[1:]) if b > a + 1]
        count = sum(b - a - 1 for a, b in gaps)
        if count < th.P44_MIN_MISSING:
            return 0
        for a, b in gaps:
            evidence.extend((seen[a], seen[b]))
        return count

    for f, seq in _numeric(ctx, "rtp_seq"):
        key = (f.get("stream"), f.get("src"), f.get("sport"), f.get("dst"),
               f.get("dport"), tag_value(f, "rtp_ssrc"))
        if None in key or "" in key or not 0 <= seq <= 65535:
            continue
        high, seen = segments.get(key, (seq, {}))
        # Compare within the nearest 16-bit cycle. A large jump may be a restart.
        delta = (seq - high + 32768) % 65536 - 32768
        if abs(delta) > th.P44_RESET_DELTA:
            missing += finish(seen)
            high, seen, delta = seq, {}, 0
        seen.setdefault(high + delta, f)
        segments[key] = (max(high, high + delta), seen)
    for _, seen in segments.values():
        missing += finish(seen)
    return _finding("P44", evidence, missing_sequences=missing)


@register("P45_RTCP_LOSS")
def loss_reports(ctx):
    reports = [(f, v) for f, v in _numeric(ctx, "rtcp_loss") if th.P45_MIN_FRACTION <= v <= 255]
    if reports:
        return _finding("P45", (f for f, _ in reports), max_loss_ratio=max(v for _, v in reports) / 256)


@register("P49_TCP_ACK_TRAIN")
def ack_train(ctx):
    runs = [(f, v) for f, v in _numeric(ctx, "dup_ack_run") if v >= th.P49_ACK_NUMBER]
    if runs:
        return _finding("P49", (f for f, _ in runs), max_ack_run=max(v for _, v in runs))


@register("U50_TIME_REVERSAL")
def time_reversal(ctx):
    evidence = []
    maximum = 0
    previous = None
    for f in ctx.frames:
        current = _ts(f)
        if previous is not None and current is not None and previous > current + th.U50_REVERSAL_SEC:
            maximum = max(maximum, previous - current)
            evidence.extend((last, f))
        previous, last = current, f
    return _finding("U50", evidence, reversals=len(evidence) // 2, max_reversal_sec=maximum)
