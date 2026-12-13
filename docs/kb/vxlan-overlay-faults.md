---
title: VXLAN Overlay 典型故障专题
rule_ids: [R05_ARP_CONFLICT, S09_MTU_BLACKHOLE]
protocols: [VXLAN, UDP, ARP, ICMP, BGP]
kind: topic
symptoms: 跨主机同网段不通、大包不通小包通、虚机迁移后邻居错乱、部分 VNI 不通
severity: 中
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

VXLAN 使用数据报封装内层以太网帧。跨主机通信依赖接入映射、底层路径可达性、封装尺寸和远端转发状态。先确认目标流量是否确实跨越隧道，再检查隧道两端的实际收发。记录同一时段的封装流量和相关控制反馈，避免只采集数据端口而漏掉过大报文反馈。

## 排查步骤

1. 离线查看默认端口的封装流量 `tshark -n -r vtep1.pcap -Y "udp.port==4789" -T fields -e frame.number -e ip.src -e ip.dst -e vxlan.vni`。
2. 在 PowerShell 中按标识和内部地址分组 `tshark -n -r vtep1.pcap -Y "vxlan" -T fields -e vxlan.vni -e arp.src.proto_ipv4 -e arp.src.hw_mac | Group-Object | Sort-Object Count -Descending`。
3. 核对路径上限时统一内外层长度口径。若出现分片反馈，核对被引用的外层数据报长度以及后续调整。
4. 查看二类地址路由通告和移动序列，再核对实际安装的转发结果。控制更新可能经由路由反射器传播。

## 正常反例与复测

同一地址存在多个应答时，先按租户分组并核对冗余网关、代理应答及迁移记录。源端口随业务流变化也可能正常。复测时对照两端封装标识、实际目的端点和内部业务是否恢复。

参考 [RFC 7348](https://www.rfc-editor.org/rfc/rfc7348.html) 和 [RFC 7432](https://www.rfc-editor.org/rfc/rfc7432.html)。
