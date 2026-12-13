---
title: 两端都看到重传，缺口最早出现在哪里
rule_ids: [R01_RETRANS_STORM, P49_TCP_ACK_TRAIN]
protocols: [TCP]
kind: topic
aliases: [丢包定位, 重传定位, 序号缺口, ACK丢失]
symptoms: 某方向反复发送同一段数据，接收端有时已经确认
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在发送端出口和接收端入口同时保留双向流量，记录采集丢弃计数。若连接经过代理或网关终止，先确定两份记录是否仍属于同一条传输连接。避免跨文件直接比较自动分配的流编号。

## 排查步骤

1. 选择一段重发数据，按字节序号范围查找首次发送和后续发送。
2. 若接收端已收到原段，检查对应累计确认或选择性确认是否回到发送端。
3. 若接收端只见重发段，结合中间点记录缩小首次出现缺口的区间，再与接口丢弃时间核对。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp" -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.seq_raw -e tcp.ack_raw -e tcp.len -e tcp.analysis.retransmission`

## 正常反例与复测

乱序到达、分段大小变化及单侧采集缺失都会影响逐帧比对。一次未见确认也可能是延迟确认。复测应验证同一字节范围最终是否交付，分别记录数据方向、确认方向和未能覆盖的区段。

参考 [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html) · [RFC 5681](https://www.rfc-editor.org/rfc/rfc5681.html)。
