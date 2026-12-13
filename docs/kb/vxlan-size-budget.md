---
title: 跨隧道只通小包，计算实际封装开销
rule_ids: [S09_MTU_BLACKHOLE, S22_IPV6_PACKET_TOO_BIG]
protocols: [VXLAN, IPv4, IPv6, ICMP]
kind: topic
aliases: [VXLAN MTU, 封装开销, 隧道大包不通, VTEP分片]
symptoms: 同机架大文件正常，经过封装后大段反复重传
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在隧道入口封装前和封装后分别记录同一批业务数据，另取底层路径最小接口上限和远端解封装结果。先统一比较口径，避免把包括以太网头的抓包长度直接与三层接口上限比较。

## 排查步骤

1. 按内层三层包长加上内层以太网头、隧道头、数据报头和外层网络头计算。
2. 普通无标签内层帧使用基础外层 IPv4 时通常增加五十字节。
3. 改用外层 IPv6 或保留内层标签时重新计算。
4. 对照实际外层长度及返回的过大反馈，检查发送端是否调整。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "vxlan || icmp.type == 3 || icmpv6.type == 2" -T fields -e frame.number -e frame.time_relative -e frame.len -e ip.len -e ipv6.plen -e vxlan.vni -e icmp.mtu -e icmpv6.mtu`

## 正常反例与复测

不同平台展示的接口上限可能包含不同层次。仅看到某个长度的段重传不能证明封装超限。复测使用原业务跨过此前失败的长度范围，核实外层实际交付、远端解封装及接收确认。

参考 [RFC 7348](https://www.rfc-editor.org/rfc/rfc7348.html) · [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191.html)。
