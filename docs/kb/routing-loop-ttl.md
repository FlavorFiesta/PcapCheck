---
title: TTL 超时是否意味着路由环路
rule_ids: [P31_HOP_LIMIT]
protocols: [IP, ICMP, IPv6]
kind: topic
aliases: [路由环路, TTL超时, Time Exceeded, 跳数耗尽]
symptoms: 访问特定前缀时反复收到生存时间耗尽，部分路径时好时坏
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在业务源端和疑似重复经过的两段转发链路保留同一时刻的报文，核对故障前缀在各节点的实际下一跳。将正常业务与主动路径测量产生的报文分开，记录路由调整和备用路径生效的时间。

## 排查步骤

1. 先区分转发中跳数耗尽和分片重组超时，再将错误内引用的原始头部与业务请求匹配。
2. 用多个采集点确认同一数据报是否重复经过相同链路且跳数持续减少。
3. 若只看到部分节点交替出现，对照等价分流和回程路径。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "icmp.type == 11 || icmpv6.type == 3" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e ip.ttl -e icmp.code -e ipv6.hlim -e icmpv6.code`

## 正常反例与复测

路径探测故意设置较小初始跳数，出现超时属于预期现象。个别节点不回复也无法证明该处存在环路。复测要确认故障时的下一跳关系已消失，原始业务能到达目标并取得有效应答。

参考 [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812.html) · [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.html)。
