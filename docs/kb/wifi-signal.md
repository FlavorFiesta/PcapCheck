---
title: 无线信号时强时弱，区分覆盖与采集偏差
rule_ids: []
protocols: [802.11, Radiotap]
kind: topic
aliases: [信号弱, RSSI低, 无线覆盖差, 信号忽强忽弱]
symptoms: 走到会议室边缘后吞吐下降，信号读数随位置变化
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在相同终端、相同路径和相近业务负载下分别记录正常与异常时段。标明分析仪的位置、天线和信道，同时向管理员取得接入点观察到的客户端信号及重试统计。保留用户感知卡顿的具体时间。

## 排查步骤

1. 按发送地址与接入点分组，分别画出上下行信号随时间的变化。
2. 先确认数值下降是否与换接入点同时发生，再对照重试、实际传输耗时和有线侧服务响应。
3. 如果只有分析仪读数下降，优先检查采集位置变化。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "wlan_radio.signal_dbm" -T fields -e frame.number -e frame.time_relative -e wlan.sa -e wlan.bssid -e wlan_radio.signal_dbm -e wlan_radio.channel`

## 正常反例与复测

接收信号是接收端所在位置的观测，无法直接代替另一端的测量。不同硬件显示的绝对值也不宜横向套用固定阈值。复测以同一路段业务停顿是否缩短、双方统计是否改善为准。

参考 [Wireshark 无线字段](https://www.wireshark.org/docs/dfref/w/wlan.html)。
