"""Enterprise KB regression. Rebuild offline field queries, never run article shell text."""
from pathlib import Path
from ipaddress import IPv6Address
import re
import struct
import subprocess

import pytest
import pcapcraft as pc

from app import kb, settings, tshark_service
from app.api.settings_api import kb_articles


LIBRARY = Path(__file__).resolve().parents[2] / "docs/kb"
# Symptom, expected topic, and expected matching synthetic frame numbers.
CASES = [
    ("网关不通", "gateway-arp", {1}),
    ("换工位上不了网", "access-vlan", {1, 2}),
    ("DHCP 中继", "dhcp-relay", {2}),
    ("租约到期", "dhcp-renewal", {2}),
    ("主机不可达", "icmp-unreachable", {3}),
    ("REFUSED", "dns-refused", {4}),
    ("DNS空回答", "dns-empty-answer", {5, 6}),
    ("分域解析", "dns-split-view", {4, 5, 6}),
    ("UDP转TCP", "dns-tcp-fallback", {6}),
    ("SLAAC", "ipv6-ra-slaac", {14}),
    ("DHCPv6无响应", "dhcpv6-address", {15}),
    ("双栈回退", "dual-stack-fallback", {4, 5, 6}),
    ("RADIUS超时", "radius-response", {16}),
    ("找不到域控", "ad-dc-discovery", {7}),
    ("自动代理", "proxy-pac", {4, 5, 6, 7}),
    ("代理认证失败", "proxy-auth-407", {10}),
    ("HTTP 403", "http-access-denied", {8, 9}),
    ("重定向循环", "http-redirect-loop", {11}),
    ("接口限流", "http-rate-limit", {12}),
    ("首字节慢", "http-response-delay", {8, 9, 10, 11, 12, 13}),
]


@pytest.mark.parametrize("query,topic,frames", CASES)
def test_topic_discovery(monkeypatch, query, topic, frames):
    monkeypatch.setattr(settings, "load_settings", lambda: {"kb_dir": str(LIBRARY)})
    hit = kb_articles(q=query)["articles"][0]
    assert hit["id"] == topic and hit["kind"] == "topic"
    assert hit["pending_review"] and hit["protocols"]
    body = kb.article_by_id(topic)["content"]
    for section in ("抓包位置", "排查步骤", "正常反例与复测", "https://"):
        assert section in body
    for rid in hit["rule_ids"]:
        links = kb.match_kb_ids([rid])
        assert topic in links[1:]


@pytest.mark.parametrize("query,topics", [
    ("拿不到 IP", {"dhcp-failure", "dhcp-relay"}),
    ("无法获取 IP", {"dhcp-failure", "dhcp-relay"}),
    ("网页打不开", {"dns-failure", "dual-stack-fallback", "http-access-denied"}),
])
def test_multiple_paths_for_ambiguous_symptoms(query, topics):
    hits = kb.scan_articles(str(LIBRARY), query=query)
    assert topics <= {a["id"] for a in hits[:3]}


@pytest.fixture(scope="module")
def office_trace(tmp_path_factory):
    mac1, mac2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
    a, b = "192.0.2.1", "192.0.2.2"
    eth = pc.eth(mac1, mac2, 0x0800)
    packets = [
        pc.eth(mac2, mac1, 0x0806) + pc.arp_packet(1, a, mac1, b),
        pc.eth_ip_udp(mac1, a, mac2, b, 68, 67, pc.dhcp_message(3, 1)),
        eth + pc.ipv4(b, a, 1, pc.icmp(3, 1, pc.ipv4(a, b, 17, pc.udp(43000, 5678, b"")))),
    ]
    for qid, code in enumerate((5, 0, 0), 1):
        response = bytearray(pc.dns_message(qid, "intranet.test", True, code))
        if qid == 3:
            response[2] |= 2  # truncated
        packets.append(pc.eth_ip_udp(mac2, b, mac1, a, 53, 40000, bytes(response)))
    query = pc.dns_message(4, "_ldap._tcp.dc._msdcs.office.test", False)
    packets.append(pc.eth_ip_udp(mac1, a, mac2, b, 40000, 53, query[:-4] + bytes.fromhex("00210001")))
    for code in (401, 403, 407, 302, 429, 200):
        segment = pc.tcp(80, 50000 + code, 1, 1, 0x18, payload=pc.http_response(code, "Test"))
        packets.append(eth + pc.ipv4(b, a, 6, segment))
    # Router advertisement, DHCPv6 Solicit and EAPOL-Start carry no user data.
    def ipv6_frame(next_header, dest, body):
        header = struct.pack("!IHBB", 6 << 28, len(body), next_header, 255)
        addresses = IPv6Address("fe80::1").packed + IPv6Address(dest).packed
        return pc.eth(mac2, mac1, 0x86DD) + header + addresses + body

    packets.extend([
        ipv6_frame(58, "ff02::1", bytes.fromhex("8600000040000708") + bytes(8)),
        ipv6_frame(17, "ff02::1:2", pc.udp(546, 547, bytes.fromhex("01000001"))),
        pc.eth(mac2, mac1, 0x888E) + bytes.fromhex("02010000"),
    ])
    path = tmp_path_factory.mktemp("office") / "sample.pcap"
    return pc.write_pcap(path, list(enumerate(packets, 1)))


@pytest.mark.tshark
@pytest.mark.parametrize("query,topic,frames", CASES)
def test_offline_article_filter(office_trace, query, topic, frames):
    body = kb.article_by_id(topic, str(LIBRARY))["content"]
    match = re.search(r'`tshark -n -r "capture.pcapng" -Y "([^"]+)" -T fields((?: -e [\w.]+)+)`', body)
    assert match, topic
    args = [tshark_service.resolve_tshark(), "-n", "-r", office_trace, "-Y", match[1],
            "-T", "fields", *match[2].split()]
    result = subprocess.run(args, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert {int(row.split(b"\t")[0]) for row in result.stdout.splitlines()} == frames
