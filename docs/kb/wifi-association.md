---
title: 能看到无线名称但关联失败
rule_ids: [S40_WLAN_ASSOC_DENIED]
protocols: [802.11, EAPOL]
kind: topic
aliases: [关联失败, WiFi连不上, 搜得到连不上, 关联拒绝]
symptoms: 能看到网络名称，点击连接后很快退回未连接状态
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端附近记录目标信道的管理帧，并核对接入点的关联事件和终端无线日志。先锁定本次连接实际使用的客户端地址及目标接入点，避免把同名网络下其他设备的请求拼进来。

## 排查步骤

1. 按时间排列认证、关联或重新关联的请求与响应。
2. 检查响应中的状态码及后续交换，若已明确拒绝，结合接入点日志核对资源限制、能力协商和接入策略。
3. 若关联成功后才长时间等待，继续核查企业认证与地址获取阶段。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "wlan.fc.type_subtype in {0,1,2,3,11}" -T fields -e frame.number -e frame.time_relative -e wlan.sa -e wlan.da -e wlan.bssid -e wlan.fixed.status_code`

## 正常反例与复测

仅见请求没有响应可能是监听位置无法收到对端信号。一次失败后换到另一台接入点并迅速成功也可能无业务影响。复测应核对最终关联的接入点、认证结果和首个成功业务请求。

参考 [Wireshark 无线字段](https://www.wireshark.org/docs/dfref/w/wlan.html)。
