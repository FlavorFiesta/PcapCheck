"""Offline examples for wireless, media, routing and multi-point analysis."""
from pathlib import Path
import re
import shlex
import struct
import subprocess

import pytest

import pcapcraft as pc
from app import kb, settings, tshark_service
from app.api.settings_api import kb_articles
from app.rules.base import RuleContext
from app.rules.p15_rtp_oneway import check as oneway


LIBRARY = Path(__file__).resolve().parents[2] / "docs/kb"
QUERIES = {
    "wifi-capture": "抓不到管理帧",
    "wifi-association": "关联失败",
    "wifi-signal": "信号弱",
    "wifi-retry": "无线重试",
    "wifi-powersave": "锁屏掉线",
    "wifi-after-roam": "漫游后没网",
    "sip-registration": "SIP注册失败",
    "sip-setup": "响铃慢",
    "sip-final-ack": "接通后断线",
    "sip-refresh": "定时掉话",
    "sdp-direction": "保持后无声",
    "rtp-dtmf": "DTMF失败",
    "rtp-sequence": "RTP丢包",
    "rtp-jitter": "RTP抖动",
    "rtcp-reports": "RTCP报告",
    "srtp-silence": "SRTP无声",
    "video-freeze": "视频定格",
    "ice-relay": "ICE失败",
    "quic-fallback-delay": "QUIC回退",
    "quic-network-change": "QUIC迁移",
    "capture-time-align": "时间对齐",
    "mirror-duplicates": "镜像重复",
    "capture-offload": "校验和错误",
    "tcp-gap-location": "丢包定位",
    "ecmp-flow-path": "ECMP不均",
    "dc-microburst": "微突发",
    "qos-dscp": "DSCP改写",
    "tcp-ecn": "ECN拥塞",
    "ipv4-pmtu-proof": "大文件传不动",
    "tcp-mss-direction": "MSS不一致",
    "nat-port-capacity": "NAT端口耗尽",
    "nat-udp-idle": "UDP映射超时",
    "asymmetric-routing": "非对称路由",
    "vpn-split-route": "VPN部分不通",
    "ipsec-nat-change": "IPsec不通",
    "vxlan-vni-map": "VNI不一致",
    "vxlan-size-budget": "VXLAN MTU",
    "evpn-mobility": "MAC漂移",
    "vrf-import": "VRF不通",
    "bgp-peer-reset": "BGP邻居震荡",
    "bgp-prefix-withdraw": "BGP撤路",
    "ospf-adjacency": "OSPF邻居起不来",
    "bfd-flap": "BFD震荡",
    "routing-loop-ttl": "路由环路",
    "lb-backend-path": "负载均衡异常",
}


@pytest.mark.parametrize("topic,query", QUERIES.items())
def test_topic_search_and_context(topic, query, monkeypatch):
    monkeypatch.setattr(settings, "load_settings", lambda: {"kb_dir": str(LIBRARY)})
    results = kb_articles(q=query)["articles"]
    assert results and results[0]["id"] == topic
    article = kb.article_by_id(topic)
    assert article["pending_review"] and article["kind"] == "topic"
    for heading in ("抓包位置", "排查步骤", "正常反例与复测", "https://"):
        assert heading in article["content"]
    for rule in article["rule_ids"]:
        hits = kb_articles(q=rule)["articles"]
        assert hits[0]["kind"] == "rule"
        assert topic in [r["id"] for r in hits[1:]]


def test_media_single_direction_is_only_a_hint():
    def frame(i, reverse=False):
        a, b = ("b", "a") if reverse else ("a", "b")
        return dict(no=i, ts=i/50, stream=1, src=a, dst=b, sport=6000, dport=6000,
                    analysis=["rtp_ssrc=" + a])

    frames = [frame(i) for i in range(1, 11)]
    assert not oneway(RuleContext("test", {}, frames[:-1]))
    hint, = oneway(RuleContext("test", {}, frames))
    assert hint.tier == "potential" and "双向采集" in hint.suggestion
    assert not oneway(RuleContext("test", {}, frames + [frame(11, True)]))


@pytest.fixture(scope="module")
def traces(tmp_path_factory):
    root = tmp_path_factory.mktemp("media")
    mac1, mac2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
    a, b = "192.0.2.1", "192.0.2.2"
    eth = pc.eth(mac2, mac1, 0x0800)

    def udp(port, data):
        return pc.eth_ip_udp(mac1, a, mac2, b, 51000, port, data)

    def segment(seq, flags, data=b""):
        return eth + pc.ipv4(a, b, 6, pc.tcp(41000, 80, seq, 1, flags, payload=data))

    def media(seq):
        return udp(6000, struct.pack("!BBHII", 128, 0, seq, 160 * seq, 77) + bytes(160))

    def request(method):
        return udp(5060, (f"{method} sip:example.test SIP/2.0\r\n"
                          f"Call-ID: sample\r\nCSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n").encode())

    inner = pc.eth(mac2, mac1, 0x0806) + pc.arp_packet(1, a, mac1, b)
    packets = [
        segment(10, 2), segment(11, 24, b"sample"), segment(17, 16),
        media(100), media(102), media(101),  # delayed, not lost
        request("REGISTER"), request("INVITE"), request("ACK"), request("BYE"),
        udp(4789, bytes.fromhex("0800000000006400") + inner),
        eth + pc.ipv4(a, b, 1, pc.icmp(11, 0, pc.ipv4(a, b, 17, pc.udp(40000, 45000, b"")))),
        udp(3784, struct.pack("!BBBBIIIII", 32, 192, 3, 24, 1, 2, 100000, 100000, 0)),
        udp(443, b"test"),
    ]
    trace = pc.write_pcap(root / "sample.pcap", list(enumerate(packets, 1)))
    # A raw 802.11 link rather than an Ethernet capture with invented signal data.
    wlan = root / "wlan.pcap"
    address = bytes.fromhex("020000000001020000000002020000000003")
    with wlan.open("wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i, flags in enumerate((0x00, 0x08, 0x0808, 0x1008), 1):
            packet = struct.pack("<HH", flags, 0) + address + bytes(10)
            f.write(struct.pack("<IIII", i, 0, len(packet), len(packet)))
            f.write(packet)
    return trace, str(wlan)


# Frame numbers for representative positive results and contrasting traffic.
EXPECTED = {
    "wifi-capture": {1, 2, 3, 4}, "wifi-association": {1}, "wifi-retry": {2, 3, 4},
    "wifi-powersave": {4}, "wifi-signal": set(),  # no radio metadata
    "sip-registration": {7}, "sip-setup": {8}, "sip-final-ack": {9, 10},
    "sip-refresh": {8, 10}, "rtp-sequence": {4, 5, 6}, "rtp-jitter": {4, 5, 6},
    "tcp-mss-direction": {1}, "mirror-duplicates": {2}, "capture-time-align": {1, 2, 3},
    "vxlan-vni-map": {11}, "vxlan-size-budget": {11}, "evpn-mobility": {11},
    "routing-loop-ttl": {12}, "bfd-flap": {13}, "quic-fallback-delay": {14},
}


@pytest.mark.tshark
@pytest.mark.parametrize("topic", QUERIES)
def test_article_filter(topic, traces):
    body = kb.article_by_id(topic, str(LIBRARY))["content"]
    # Only use the filter and field names. Never run a command from Markdown.
    snippet, = re.findall(r"`(tshark [^`]+)`", body)
    parts = shlex.split(snippet)
    assert parts[:5] == ["tshark", "-n", "-r", "capture.pcapng", "-Y"]
    assert parts[6:8] == ["-T", "fields"]
    fields = parts[9::2]
    assert fields[0] == "frame.number" and parts[8::2] == ["-e"] * len(fields)
    assert all(re.fullmatch(r"\w[\w.-]*", field) for field in fields)
    path = traces[int(topic.startswith("wifi-") and topic != "wifi-after-roam")]
    args = [tshark_service.resolve_tshark(), "-n", "-r", path, "-d", "udp.port==6000,rtp",
            "-Y", parts[5], "-T", "fields", *parts[8:]]
    result = subprocess.run(args, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    if topic in EXPECTED:
        assert {int(row.split(b"\t")[0]) for row in result.stdout.splitlines()} == EXPECTED[topic]
