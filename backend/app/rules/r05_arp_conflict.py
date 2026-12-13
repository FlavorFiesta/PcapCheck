# -*- coding: utf-8 -*-
"""R05 ARP IP 冲突(确诊)。

同一发送 IP 在 ARP 报文中由 >=2 个不同 MAC 宣告(含 gratuitous ARP 冲突),判定 IP 冲突。
数据来源:导入时为每个 ARP 帧打的 `arp_sender=<ip>|<mac>` 标签。
"""
from __future__ import annotations

import re
from collections import defaultdict

from ..rules.base import Finding, RuleContext, cap_evidence
from ..rules.registry import register
from ..rules import thresholds as th


@register("R05_ARP_CONFLICT")
def check(ctx: RuleContext):
    ip_macs: dict = defaultdict(lambda: defaultdict(list))  # ip -> mac -> [frame]
    for f in ctx.frames:
        for t in f.get("analysis", []):
            if t.startswith("arp_sender="):
                payload = t[len("arp_sender="):]
                ip, _, mac = payload.partition("|")
                # RFC 5227 probes do not claim ownership of their sender address.
                if not ip or ip == "0.0.0.0":
                    continue
                mac = mac.lower().replace("-", ":")
                if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
                    continue
                if mac == "00:00:00:00:00:00" or int(mac[:2], 16) & 1:
                    continue
                ip_macs[ip][mac].append(f)
    findings = []
    for ip, macs in ip_macs.items():
        if len(macs) < th.R05_MIN_MACS:
            continue
        frames = sorted((f for lst in macs.values() for f in lst), key=lambda f: f["no"])
        findings.append(Finding(
            rule_id="R05_ARP_CONFLICT",
            tier="confirmed",
            title=f"ARP IP 地址冲突:{ip}",
            evidence_frames=cap_evidence(frames),
            stats={
                "ip": ip,
                "mac_count": len(macs),
                "macs": {m: len(lst) for m, lst in macs.items()},
                "conflict_frames": len(frames),
            },
            suggestion=(
                "同一发送 IP 对应多个 MAC。先核对网关高可用切换、代理 ARP 和虚拟机迁移记录，再结合交换机端口和地址分配记录排查冲突。"
            ),
        ))
    return findings
