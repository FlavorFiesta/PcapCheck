---
title: 锁屏后消息延迟，排查无线省电与应用休眠
rule_ids: []
protocols: [802.11, TCP]
kind: topic
aliases: [锁屏掉线, 省电模式, 唤醒后断网, 消息延迟]
symptoms: 锁屏后通知积压，点亮屏幕后成批到达
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端、接入点有线入口与空口同时记录一次锁屏到唤醒过程。对照应用日志中消息生成时间、系统后台运行状态和接入点为该终端缓存数据的统计。保持测试账号、网络和消息频率一致。

## 排查步骤

1. 先看锁屏期间消息是否已到达接入点，再观察终端发送帧中的电源管理位与下行更多数据标志。
2. 将实际下行交付时间与终端确认、应用显示时间对齐。
3. 若报文已及时交付而通知延后，优先核对后台任务调度。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "wlan.fc.pwrmgt == 1 || wlan.fc.moredata == 1" -T fields -e frame.number -e frame.time_relative -e wlan.ta -e wlan.ra -e wlan.fc.pwrmgt -e wlan.fc.moredata`

## 正常反例与复测

进入省电状态属于正常行为。单个标志不能证明缓存溢出或接入点丢包，短抓包还可能遗漏唤醒过程。用同一应用前台与后台的两次记录对照，分别报告网络交付延时和用户可见延时。

参考 [Wireshark 无线字段](https://www.wireshark.org/docs/dfref/w/wlan.html)。
