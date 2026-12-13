---
title: 两边 MSS 不一样，如何判断受影响方向
rule_ids: [S09_MTU_BLACKHOLE, S22_IPV6_PACKET_TOO_BIG]
protocols: [TCP, IPv4, IPv6]
kind: topic
aliases: [MSS不一致, MSS调整, MSS过小, 握手MSS]
symptoms: 隧道启用后下载变慢，握手两端通告的最大段长度不同
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端和服务端保留完整握手及后续实际传输，若有中间设备调整段长度，在设备两侧对照同一次握手。核对是否存在连接代理，避免把两条独立连接的不同通告当成沿途改写。

## 排查步骤

1. 按通告方分别记录最大段长度。
2. 客户端在请求中通告的数值约束服务端向它发送的数据，反方向看服务端的通告。
3. 再对照实际数据长度、协议头选项和出口可承载尺寸。
4. 若沿途数值改变，核对边界设备配置与隧道封装预算。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp.flags.syn == 1" -T fields -e frame.number -e frame.time_relative -e ip.src -e ipv6.src -e tcp.srcport -e tcp.dstport -e tcp.options.mss_val`

## 正常反例与复测

双方接口能力不同，通告不相等很常见。选项开销和应用写入大小也会让实际段更小。仅凭数值偏小无法解释所有慢速。复测在网卡外检查两个方向的实际分段与确认进展。

参考 [RFC 6691](https://www.rfc-editor.org/rfc/rfc6691.html) · [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)。
