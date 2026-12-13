---
title: 只有链路本地地址或没有 IPv6 默认路由
rule_ids: [S21_IPV6_NEIGHBOR_TIMEOUT]
protocols: [IPv6, ICMPv6, NDP]
kind: topic
aliases: [SLAAC, RA丢失, 没有IPv6地址, IPv6没有默认路由, 只有fe80, 路由器通告]
symptoms: 终端只有链路本地地址，取得全局地址后仍无法跨网段访问
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在故障主机业务接口和同一链路的路由器接口观察重新接入过程。记录接口地址、前缀和默认路由的生效时间。不要只在上游三层出口抓包，路由器通告通常只在本链路传递。

## 排查步骤

1. 先对照路由器请求和通告，再分别检查两件事。
2. 通告中的路由器寿命决定发送者能否作为默认路由器。
3. 前缀信息里的自主配置标志、前缀长度和有效寿命则影响地址生成。
4. 若前缀符合要求却没有可用地址，对照重复地址检测过程及终端事件日志。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "icmpv6.type == 133 || icmpv6.type == 134 || icmpv6.type == 135 || icmpv6.type == 136" -T fields -e frame.number -e ipv6.src -e ipv6.dst -e icmpv6.type -e icmpv6.nd.ra.router_lifetime`

## 正常反例与复测

路由器寿命为零仍可携带有效前缀信息。终端有地址也未必有默认路由。仅在短片段内看不到周期通告不能判断路由器故障。复测时分别核对可用地址、默认下一跳以及实际跨网段业务。

参考 [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.html) · [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862.html)。
