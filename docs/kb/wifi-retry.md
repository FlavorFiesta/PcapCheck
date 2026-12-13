---
title: 空口重试多，是否真的发生了 TCP 丢包
rule_ids: [P14_RETRANS_TREND, P41_WLAN_RETRIES]
protocols: [802.11, TCP]
kind: topic
aliases: [无线重试, 空口重传, WiFi丢包, Retry过高]
symptoms: 无线侧重试标记很多，但应用吞吐时好时坏
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在同一信道采集原始无线数据帧，并在接入点有线侧和终端留存相同时间段的业务流。记录采集端丢帧计数、接入点重试统计与业务方向。先把管理帧和其他用户的流量排除。

## 排查步骤

1. 按发送端、接收端和业务类别分组，比较重试标记及相邻序号。
2. 统计时分母要包含第一次发送的数据帧。
3. 检查重试峰值附近的业务时延、传输层确认推进和有线侧是否出现相同数据的重复发送。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "wlan.fc.type == 2" -T fields -e frame.number -e frame.time_relative -e wlan.ta -e wlan.ra -e wlan.seq -e wlan.fc.retry -e wlan.qos.tid`

## 正常反例与复测

无线链路重试后可能已经成功交付，上层完全看不到重传。监听端漏掉首次发送也可能只收到带重试标志的帧。不要用空口重试比例替代端到端丢包率。复测同时比较原业务完成时间和接入点计数。

参考 [Wireshark 无线字段](https://www.wireshark.org/docs/dfref/w/wlan.html)。
