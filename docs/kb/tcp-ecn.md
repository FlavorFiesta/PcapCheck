---
title: 重传不多但吞吐下降，查看显式拥塞通知
rule_ids: [P47_IPV4_CE]
protocols: [TCP, IPv4]
kind: topic
aliases: [ECN拥塞, CE标记, ECE反馈, CWR]
symptoms: 带宽下降时接口丢弃较少，数据段与确认中出现拥塞相关标记
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在发送端、接收端和可疑队列前后保留同一条连接，覆盖最初的握手和性能下降时段。获取设备队列的显式标记计数及终端传输统计。示例按传统 IPv4 上的经典 TCP 拥塞反馈解释。

## 排查步骤

1. 先看握手阶段是否协商支持，再核对数据报的拥塞经历标记与反向确认中的回显。
2. 检查发送端后续响应及实际发送节奏，并对照同一时间队列深度是否增加。
3. 若流量经过重新封装，应分别检查内外头部的标记传递。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp && ip" -T fields -e frame.number -e frame.time_relative -e ip.dsfield.ecn -e tcp.flags.syn -e tcp.flags.ece -e tcp.flags.cwr -e tcp.len`

## 正常反例与复测

握手阶段的标志位可以用于协商，不代表路径已经拥塞。连续多次回显也未必对应多次独立标记。若采用其他反馈扩展，应依据协商模式解析。复测比较排队时延、标记比例和有效吞吐。

参考 [RFC 3168](https://www.rfc-editor.org/rfc/rfc3168.html)。
