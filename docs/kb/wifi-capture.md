---
title: 为什么抓不到无线管理帧
rule_ids: []
protocols: [802.11, Radiotap]
kind: topic
aliases: [抓不到管理帧, 只有以太网帧, 监听模式, 空口抓包]
symptoms: 无线连接正常，文件里却只有 IP 报文
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在获准采集的无线网络内，先查看文件的接口封装和网卡工作方式。保留同一时段的终端普通接口记录与无线分析仪记录，并向管理员确认目标接入点实际使用的频段、主信道和带宽。

## 排查步骤

1. 先用协议树检查首层是否为无线帧，再查看目标接入点的信标是否连续可见。
2. 若只见以太网封装，转到能提供原始无线帧的采集点。
3. 若能看到其他接入点却没有目标设备，核对信道切换时间、覆盖范围和采集过滤条件。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "wlan" -T fields -e frame.number -e frame.time_relative -e wlan.fc.type_subtype -e wlan.bssid -e radiotap.channel.freq`

## 正常反例与复测

普通终端接口往往只交付已处理的数据，缺少管理帧不能说明终端未关联。无线头存在但没有信号字段，也可能是驱动没有提供该项。复测用已知接入点的信标与一次正常接入作对照。

参考 [Wireshark 无线采集](https://wiki.wireshark.org/CaptureSetup/WLAN)。
