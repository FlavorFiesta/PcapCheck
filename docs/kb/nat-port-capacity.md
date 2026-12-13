---
title: 老连接正常，新连接失败，核对源地址转换资源
rule_ids: [S18_TCP_CONNECT_TIMEOUT]
protocols: [TCP, NAT]
kind: topic
aliases: [NAT端口耗尽, SNAT耗尽, 新连接失败, 地址转换失败]
symptoms: 高并发时部分客户端建连超时，已有长连接不受影响
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在转换设备内侧和外侧同时记录一批成功及失败的新连接。取得同一出口地址池的映射创建失败计数、端口使用量、会话表容量及策略匹配日志。先确认测试连接实际使用的出口，而非只看设备总量。

## 排查步骤

1. 按时间、目的端点和转换记录匹配内外两组地址端口。
2. 若内侧发起而外侧没有对应记录，查看是否同时出现分配失败。
3. 若外侧已发出，继续核对响应是否返回及能否找到原映射。
4. 比较不同出口或地址池的成功率。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp.flags.syn == 1 || tcp.flags.reset == 1" -T fields -e frame.number -e frame.time_relative -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.seq_raw`

## 正常反例与复测

不同内部客户端经过转换后源端口变化属于正常现象。只见建连重试也可能是客户端自身端口不足或服务侧繁忙。复测比较相同并发下新连接成功率、映射创建失败增量和连接建立耗时。

参考 [RFC 3022](https://www.rfc-editor.org/rfc/rfc3022.html)。
