"""Local diagnostic inputs. Keep credentials, payloads and protocol headers out of tags."""
from __future__ import annotations

import re

FIELDS = [
    "dns.flags.truncated", "icmpv6.code", "http.time", "http.request_in",
    "dhcpv6.msgtype", "dhcpv6.status_code", "eap.code", "radius.code",
    "wlan.fc.type_subtype", "wlan.fixed.status_code", "wlan.fc.retry", "wlan.ta", "wlan.ra",
    "sip.CSeq.method", "rtp.seq", "rtcp.pt", "rtcp.ssrc.fraction", "bgp.type",
    "bgp.notify.major_error", "ip.dsfield.ecn", "bfd.sta", "bfd.diag",
    "tcp.analysis.duplicate_ack_num", "vlan.id", "frame.interface_id",
]

_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", re.I)


def number(raw):
    if raw is None:
        return None
    try:
        return int(raw, 16 if raw.lower().startswith("0x") else 10)
    except (ValueError, AttributeError):
        return None


def observations(layers, tags):
    """Keep multi-value fields intact where meaningful; never zip ambiguous records."""
    def values(key):
        v = layers.get(key)
        return v if isinstance(v, list) else ([] if v is None else [v])

    def one(key):
        v = values(key)
        return str(v[0]) if len(v) == 1 and v[0] is not None else None

    def num(key):
        return number(one(key))

    def add(name, value):
        if value is not None:
            tags.append(f"obs.{name}={value}")

    # An ICMP error may also decode a quoted original packet. Do not re-count it.
    for prefix, family in (("icmp", 4), ("icmpv6", 6)):
        if prefix + "_type" in layers:
            kind, code = num(prefix + "_type"), num(prefix + "_code")
            if kind is not None and code is not None:
                add("icmp", f"{family}/{kind}/{code}")
            return
    if "dns_resp" in tags and "udp" in tags:
        if one("dns_flags_truncated") in ("1", "True", "true"):
            add("dns_tc", 1)
    if "http_time" in layers and (num("http_request_in") or 0) > 0 and one("http_response_code"):
        add("http_seconds", one("http_time"))
    if "arp_opcode" in layers:
        scope = (one("frame_interface_id") or "0") + ":" + ",".join(map(str, values("vlan_id")))
        if len(values("arp_src_proto_ipv4")) == len(values("arp_dst_proto_ipv4")) == 1:
            add("arp_scope", scope)
    if "dhcpv6_msgtype" in layers and num("dhcpv6_msgtype") in (2, 7):
        for code in dict.fromkeys(map(str, values("dhcpv6_status_code"))):
            add("dhcpv6", number(code))
    for key, field in (("eap_code", "eap"), ("radius_code", "radius"),
                       ("tcp_analysis_duplicate_ack_num", "dup_ack_run")):
        if key in layers:
            add(field, num(key))
    if "wlan_fc_type_subtype" in layers:
        kind = num("wlan_fc_type_subtype")
        if kind in (1, 3):
            add("assoc_status", num("wlan_fixed_status_code"))
        elif kind in (0x20, 0x28):  # Data and QoS Data, not Null/management frames.
            ta, ra = one("wlan_ta") or "", one("wlan_ra") or ""
            retry = (one("wlan_fc_retry") or "").lower()
            if _MAC.fullmatch(ta) and _MAC.fullmatch(ra) and retry in ("0", "1", "false", "true"):
                add("wifi", f"{ta.lower()}/{ra.lower()}/{int(retry in ('1', 'true'))}")
    if "sip_Status-Code" in layers:
        method = one("sip_CSeq_method")
        if method in ("INVITE", "REGISTER"):
            add("sip_" + method.lower(), num("sip_Status-Code"))
    if "rtp_seq" in layers and one("rtp_ssrc") is not None and "udp" in tags:
        add("rtp_seq", num("rtp_seq"))
    if any(number(str(v)) in (200, 201) for v in values("rtcp_pt")):
        for v in dict.fromkeys(map(str, values("rtcp_ssrc_fraction"))):
            add("rtcp_loss", number(v))
    if "bgp_type" in layers and num("bgp_type") == 3:
        add("bgp_error", num("bgp_notify_major_error"))
    if num("ip_dsfield_ecn") == 3:
        add("ecn", 3)
    if "bfd_sta" in layers and num("bfd_sta") == 1:
        add("bfd_down", num("bfd_diag"))
