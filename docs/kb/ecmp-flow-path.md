---
title: 只有部分连接慢，检查等价路径分流
rule_ids: [S08_OUT_OF_ORDER]
protocols: [TCP, UDP, IP]
kind: topic
aliases: [ECMP不均, 哈希偏斜, 部分连接慢, 单流慢]
symptoms: 相同服务的新连接表现差异大，某些端口组合持续偏慢
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

选择相同客户端和服务端的一组快慢连接，在入口、候选出口与服务端保存重叠时段的记录。由管理员提供故障时刻实际等价下一跳、接口计数和路径变更事件。若有隧道，还需区分设备看到的内外层字段。

## 排查步骤

1. 按地址、端口和协议区分连接，给每条连接记录实际出口、往返时间和重传分布。
2. 比较慢连接是否集中经过同一个成员，并核查该成员的队列、错误与路径长度。
3. 若同一流中途改变出口，核对成员变化时间与乱序发生时间。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp || udp" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport`

## 正常反例与复测

少量大流可能令字节分布不均，即使连接数分散也会出现热点。不能从一次乱序反推出哈希算法。复测要覆盖多条独立连接，按成员对照高分位延迟与业务完成时间。

参考 [RFC 2992](https://www.rfc-editor.org/rfc/rfc2992.html)。
