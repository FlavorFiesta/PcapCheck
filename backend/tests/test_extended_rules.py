"""New observations through EK parsing, report generation and the real decoder."""
import json
import struct

import pytest

import pcapcraft as pc
from app import analysis, capture_quality, db, imports, llm, rules
from app.rules import RuleContext
from app.tshark_service import parse_ek_layers


def frame(no=1, **layers):
    fields = dict(frame_number=no, frame_time_epoch=no, frame_len=100)
    fields.update(layers)
    return parse_ek_layers({k: [str(x) for x in (v if isinstance(v, list) else [v])]
                            for k, v in fields.items() if v is not None})


def check(short, frames):
    matches = rules.run_all(RuleContext("test", {}, frames))
    return next((f for f in matches if f.rule_id.startswith(short + "_")), None)


A, B = "192.0.2.1", "192.0.2.2"
MA, MB = "02:00:00:00:00:01", "02:00:00:00:00:02"


def arp(i, reply=False, vlan=1):
    return frame(i, arp_opcode=2 if reply else 1, arp_src_proto_ipv4=B if reply else A,
                 arp_dst_proto_ipv4=A if reply else B, arp_src_hw_mac=MB if reply else MA, vlan_id=vlan)


def wifi(n, retries):
    return [frame(i, wlan_fc_type_subtype="0x0028", wlan_ta=MA, wlan_ra=MB, wlan_fc_retry=int(i <= retries))
            for i in range(1, n+1)]


def media(numbers):
    return [frame(i, udp_stream=0, udp_srcport=7000, udp_dstport=8000, ip_src=A, ip_dst=B,
                  rtp_seq=seq % 65536, rtp_ssrc="0x4321") for i, seq in enumerate(numbers, 1)]


def challenges(n):
    return [frame(i, tcp_stream=0, http_response_code=407) for i in range(1, n+1)]


@pytest.mark.parametrize("short,base,key,bad,good", [
    ("S27", dict(dns_flags_response=1), "dns_flags_rcode", 5, 0),
    ("P28", dict(dns_flags_response=True, udp_stream=0), "dns_flags_truncated", True, False),
    ("S29", dict(dns_flags_response=1), "dns_flags_rcode", 1, 2),
    ("S30", dict(icmp_type=3), "icmp_code", 3, 4),
    ("P31", dict(icmpv6_type=3), "icmpv6_code", 0, 1),
    ("P33", {}, "http_response_code", 403, 401),
    ("P34", {}, "http_response_code", 429, 200),
    ("P36", dict(http_response_code=200, http_request_in=1), "http_time", 3, 2.999),
    ("S37", dict(dhcpv6_msgtype=7), "dhcpv6_status_code", [0, 2, 6], 0),
    ("S38", {}, "eap_code", 4, 3),
    ("S39", {}, "radius_code", 3, 11),
    ("S40", dict(wlan_fc_type_subtype="0x0003"), "wlan_fixed_status_code", 17, 0),
    ("S42", dict(sip_CSeq_method="INVITE"), "sip_Status-Code", 488, 486),
    ("S43", dict(sip_CSeq_method="REGISTER"), "sip_Status-Code", 403, 401),
    ("P45", dict(rtcp_pt=[201, 202]), "rtcp_ssrc_fraction", [13, 17], 12),
    ("S46", dict(bgp_type=3), "bgp_notify_major_error", 4, 6),
    ("P47", {}, "ip_dsfield_ecn", "0x03", "0x02"),
    ("S48", dict(bfd_sta=1), "bfd_diag", 1, 7),
    ("P49", {}, "tcp_analysis_duplicate_ack_num", 3, 2),
])
def test_single_frame_cases(short, base, key, bad, good):
    layers = {**base, key: bad}
    result = check(short, [frame(2, **layers)])
    assert result and result.suggestion and result.tier != "confirmed"
    assert result.evidence_frames == [2] and result.stats["evidence_count"] == 1
    assert not check(short, [frame(**base, **{key: good})])
    assert not check(short, [frame(**base)])
    assert not check(short, [frame(**layers, frame_cap_len=40)])
    assert not check(short, [frame(**layers, _ws_malformed="malformed")])


def test_arp_requires_wait_and_same_vlan():
    requests = [arp(i) for i in (1, 2, 3)]
    assert check("S32", requests + [arp(4, True, 2), frame(5)]).evidence_frames == [1, 2, 3]
    assert not check("S32", requests + [arp(4, True), frame(5)])
    assert not check("S32", requests + [frame(4)])
    assert not check("S32", requests[:2] + [arp(3, vlan=2), frame(6)])


def test_proxy_sequence_and_recovery():
    assert check("S35", challenges(3)).evidence_frames == [1, 2, 3]
    assert not check("S35", challenges(3) + [frame(4, tcp_stream=0, http_response_code=200)])
    assert not check("S35", challenges(2) + [frame(3, tcp_stream=1, http_response_code=407)])
    assert not check("S35", [frame(i, http_response_code=407) for i in range(1, 5)])


def test_wireless_ratio_and_minimum():
    assert check("P41", wifi(20, 5)).stats["max_retry_ratio"] == .25
    assert not check("P41", wifi(20, 4))
    assert not check("P41", wifi(19, 10))


def test_rtp_late_duplicates_wrap_restart_and_short_segment():
    gap = [*range(65526, 65536), *range(2, 12)]
    result = check("P44", media(gap))
    assert result.evidence_frames == [10, 11] and result.stats["missing_sequences"] == 2
    assert not check("P44", media(gap + [1, 0, 0]))
    assert not check("P44", media(gap[:-1] + [4]))
    assert not check("P44", media([*range(20), *range(900, 932)]))


def test_time_order_uses_adjacent_known_timestamps():
    assert check("U50", [frame(1, frame_time_epoch=5), frame(2)]).evidence_frames == [1, 2]
    assert not check("U50", [frame(1, frame_time_epoch=2.1), frame(2)])
    assert not check("U50", [frame(1, frame_time_epoch=5), frame(2, frame_time_epoch=None), frame(3)])


def test_ambiguous_fields_and_quoted_payload():
    assert not check("P36", [frame(http_time="inf", http_response_code=200, http_request_in=1)])
    assert not check("P36", [frame(http_time=5, http_response_code=200)])
    assert not check("S27", [frame(icmp_type=3, icmp_code=1, dns_flags_response=1, dns_flags_rcode=5)])
    assert not check("P47", [frame(ip_dsfield_ecn=[0, 3])])
    assert not check("S43", [frame(**{"sip_Status-Code": 403, "sip_CSeq_method": "INVITE"})])
    assert check("S30", [frame(icmpv6_type=1, icmpv6_code=4)])
    assert check("P31", [frame(icmp_type=11, icmp_code=0)])


def test_capped_evidence_and_fresh_context():
    ctx = RuleContext("test", {}, [frame(i, radius_code=3) for i in range(1, 101)])
    hit = next(f for f in rules.run_all(ctx) if f.rule_id.startswith("S39"))
    assert hit.stats["evidence_count"] == 100
    assert len(hit.evidence_frames) == 50 and hit.evidence_frames[-1] == 100
    ctx.frames = [frame()]
    assert not any(f.rule_id.startswith("S39") for f in rules.run_all(ctx))


def test_local_observations_excluded_from_ai(monkeypatch):
    monkeypatch.setattr(llm, "is_configured", lambda _: True)
    monkeypatch.setattr(llm, "_chat", lambda *args: args[-1][-1]["content"])
    text = llm.generate_direct_analysis({}, wifi(1, 1), {"llm": {"base_url": "", "model": ""}})
    assert "帧摘要" in text and "obs." not in text and MA not in text


@pytest.mark.tshark
def test_extended_offline_import(tmp_path):
    dns = pc.dns_message(1, "example.test", True, 5)
    truncated = dns[:2] + bytes([dns[2] | 2]) + dns[3:]
    http = pc.tcp(80, 51000, 1, 1, 0x18, payload=pc.http_response(429, "Too Many Requests"))
    bfd = struct.pack("!BBBBIIIII", 33, 64, 3, 24, 1, 2, 100000, 100000, 0)
    packets = [
        pc.eth_ip_udp(MA, A, MB, B, 53, 51000, truncated),
        pc.eth(MB, MA, 0x0800) + pc.ipv4(A, B, 6, http),
        pc.eth_ip_udp(MA, A, MB, B, 51000, 3784, bfd),
    ]
    path = pc.write_pcap(tmp_path / "new-rules.pcap", list(enumerate(packets, 1)))
    cap_id = imports.create_capture(path)
    try:
        imports.import_sync(cap_id, path)

        def report():
            rid = analysis.analyze_capture(cap_id)
            row = db.query_one("SELECT findings,coverage FROM reports WHERE id=?", (rid,))
            return {f["rule_id"][:3]: f for f in json.loads(row["findings"])}, json.loads(row["coverage"])

        from app.api.captures import list_frames
        rows = list_frames(cap_id, 0, 10, None)["frames"]
        assert len(rows) == 3
        assert not any(tag.startswith("obs.") for row in rows for tag in row["analysis"])
        hits, coverage = report()
        assert not coverage.get("incomplete_rule_inputs")
        for short, no in [("S27", 1), ("P28", 1), ("P34", 2), ("S48", 3)]:
            assert short in hits, hits.keys()
            assert hits[short]["evidence_frames"] == [no]
            assert hits[short]["kb_ids"][0].startswith("rule-")
        db.execute("UPDATE captures SET import_fingerprint=NULL WHERE id=?", (cap_id,))
        _, old = report()
        assert old["incomplete_rule_inputs"]
        assert "重新导入" in str(capture_quality.overview({"coverage": old}))
    finally:
        for table in ("frames", "reports"):
            db.execute(f"DELETE FROM {table} WHERE capture_id=?", (cap_id,))
        db.execute("DELETE FROM captures WHERE id=?", (cap_id,))


def decode(path, *options):
    from app import tshark_service as ts
    return [parse_ek_layers(row) for row in ts.iter_ek(
        ts.resolve_tshark(), ts.ek_read_args(str(path)) + list(options))]


@pytest.mark.tshark
def test_decoder_control_and_media(tmp_path):
    def udp(port, data):
        return pc.eth_ip_udp(MA, A, MB, B, 51000, port, data)

    def sip(method, code):
        return udp(5060, (f"SIP/2.0 {code} Error\r\nCall-ID: test\r\n"
                          f"CSeq: 1 {method}\r\nContent-Length: 0\r\n\r\n").encode())

    def tcp(port, data):
        return pc.eth(MB, MA, 0x800) + pc.ipv4(A, B, 6, pc.tcp(
            port, 52000, 1, 1, 0x18, payload=data))

    original = pc.ipv4(A, B, 17, pc.udp(52000, 6000, b""))
    rtcp = struct.pack("!BBHII", 129, 201, 7, 111, 222) + bytes([16]) + bytes(19)
    packets = [
        sip("INVITE", 488), sip("REGISTER", 403),
        udp(6001, rtcp),
        pc.eth(MB, MA, 0x888e) + bytes.fromhex("0200000404010004"),
        pc.eth_ip_udp(MA, A, MB, B, 1812, 51111, bytes.fromhex("03010014") + bytes(16)),
        tcp(179, b"\xff"*16 + bytes.fromhex("0015030400")),
        pc.eth(MB, MA, 0x800) + pc.ipv4(A, B, 1, pc.icmp(3, 3, original)),
        pc.eth(MB, MA, 0x800) + pc.ipv4(A, B, 1, pc.icmp(11, 0, original)),
        udp(53, pc.dns_message(2, "example.test", True, 1)),
        tcp(80, pc.http_response(403, "Forbidden")),
    ]
    packets += [pc.eth(MB, MA, 0x806) + pc.arp_packet(1, A, MA, B)] * 3
    packets += [udp(6000, struct.pack("!BBHII", 128, 0, seq, seq*160, 222) + bytes(160))
                for seq in range(22) if seq not in (10, 11)]
    path = pc.write_pcap(tmp_path / "events.pcap", list(enumerate(packets, 1)))
    frames = decode(path, "-d", "udp.port==6000,rtp", "-d", "udp.port==6001,rtcp")
    hits = {f.rule_id[:3]: f.evidence_frames for f in rules.run_all(RuleContext("test", {}, frames))}
    for no, short in enumerate(("S42", "S43", "P45", "S38", "S39", "S46",
                                "S30", "P31", "S29", "P33"), 1):
        assert hits.get(short) == [no], (short, frames[no-1]["analysis"])
    assert hits["S32"] == [11, 12, 13]
    assert hits["P44"] == [23, 24]


@pytest.mark.tshark
def test_decoder_wireless(tmp_path):
    path = tmp_path / "air.pcap"
    addresses = bytes.fromhex("020000000001020000000002020000000003")
    with path.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
        for i in range(1, 22):
            flags = 0x0010 if i == 1 else 0x0808 if i <= 6 else 0x0008
            payload = bytes.fromhex("000011000000010182") if i == 1 else bytes.fromhex("aaaa0300000088b5") + bytes(32)
            data = struct.pack("<HH", flags, 0) + addresses + struct.pack("<H", i << 4) + payload
            out.write(struct.pack("<IIII", i, 0, len(data), len(data)))
            out.write(data)
    frames = decode(path)
    assert check("S40", frames).evidence_frames == [1]
    assert check("P41", frames).evidence_frames == [2, 3, 4, 5, 6]


@pytest.mark.tshark
def test_decoder_http_timing_address_and_ack(tmp_path):
    from ipaddress import IPv6Address

    body = pc.udp(547, 546, bytes.fromhex("07000001000d00020002"))
    addr = IPv6Address("fe80::1").packed + IPv6Address("fe80::2").packed
    reply = pc.eth(MB, MA, 0x86dd) + struct.pack("!IHBB", 6 << 28, len(body), 17, 64) + addr + body
    marked = bytearray(pc.eth_ip_udp(MA, A, MB, B, 50000, 50001, b"test"))
    marked[15] |= 3

    def tcp(reverse, seq, ack, data=b"", port=80, flags=0x18):
        a, b, sp, dp = (B, A, port, 50000) if reverse else (A, B, 50000, port)
        return pc.eth(MA if reverse else MB, MB if reverse else MA, 0x800) + pc.ipv4(
            a, b, 6, pc.tcp(sp, dp, seq, ack, flags, payload=data))

    request = b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response = pc.http_response(407, "Proxy Authentication Required").replace(b"close", b"keep-alive")
    packets = [(2, reply), (1, marked)]
    for i in range(3):
        client, server = 1 + i*len(request), 1 + i*len(response)
        packets.extend([(3+i*5, tcp(False, client, server, request)),
                        (7+i*5, tcp(True, server, client+len(request), response))])
    packets.append((19, tcp(False, 1, 1, b"test", port=50002)))
    packets.extend((20+i, tcp(True, 1, 5, port=50002, flags=0x10)) for i in range(4))
    frames = decode(pc.write_pcap(tmp_path / "more.pcap", packets))
    hits = {f.rule_id[:3]: f.evidence_frames for f in rules.run_all(RuleContext("test", {}, frames))}
    for short, expected in {"S37": [1], "P47": [2], "U50": [1, 2], "S35": [4, 6, 8],
                            "P36": [4, 6, 8], "P49": [13]}.items():
        assert hits.get(short) == expected, (short, hits, frames[expected[0]-1]["analysis"])
