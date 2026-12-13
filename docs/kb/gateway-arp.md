---
title: 网关不通，先看 ARP 有没有应答
rule_ids: [R05_ARP_CONFLICT, S32_ARP_NO_REPLY]
protocols: [ARP, IPv4]
kind: topic
aliases: [网关不通, 网关ping不通, ARP无应答, 网关不可达, ARP请求无响应]
symptoms: 已拿到地址但跨网段访问失败，同网段部分主机仍能通信
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在故障终端的有线或无线业务接口抓包，对照同一网段正常终端。需要进一步定位时，在接入交换机上联和网关所在接口观察同一个请求。先记录终端的掩码、路由和下一跳，确认目标业务确实经这个网关转发。

## 排查步骤

1. 按目标 IPv4 地址找到询问网关的 ARP 请求，再按发送方地址找应答。
2. 终端连续发出请求时，检查上联能否看到相同源 MAC。
3. 若网关已答复而终端未见，沿回程核对二层转发和镜像方向。
4. 若已经学到网关地址，再检查发往业务地址的报文有没有使用预期的目的 MAC。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "arp" -T fields -e frame.number -e arp.opcode -e arp.src.proto_ipv4 -e arp.dst.proto_ipv4 -e arp.src.hw_mac`

## 正常反例与复测

缓存有效时可以没有新的请求。网关不回 ping 也可能仍在转发业务。若地址映射随时间变化，结合网关主备切换记录分析，不能直接认定 IP 冲突。复测以原业务恢复为准。

参考 [RFC 826](https://www.rfc-editor.org/rfc/rfc826.html)。
