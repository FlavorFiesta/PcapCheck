---
title: 认证反复等待，区分 RADIUS 超时和拒绝
rule_ids: [S39_RADIUS_REJECT]
protocols: [RADIUS, EAP, EAPOL]
kind: topic
aliases: [RADIUS超时, RADIUS无响应, Access-Reject, 认证超时, 反复弹认证, 802.1X认证失败]
symptoms: 终端认证反复重试，接入设备提示服务器超时，或认证失败后无法获取地址
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

先从终端或接入口观察 EAP 交换，再对照接入设备通往认证服务器的接口及服务器日志。两侧报文不同，终端通常只见 EAPOL。使用加密传输时以接入设备和服务器的认证事件为准。

## 排查步骤

1. 按接入设备、端点、标识符和时间核对每轮请求。
2. 若接入设备发出了请求而服务器无记录，检查实际目的地址和中间路径。
3. 若服务器已响应，核对接入设备是否收到并接受。
4. 已收到拒绝时核对授权策略和证书校验记录。
5. 认证成功后仍不通则继续排查动态 VLAN 和地址获取。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "eapol || radius" -T fields -e frame.number -e frame.time_relative -e eap.code -e radius.code -e radius.id`

## 正常反例与复测

Access-Challenge 表示交换还需继续，多轮问答可能正常。标识符可能复用，单独一个编号无法区分用户会话。复测用同一次接入的时间线确认认证结束、端口授权及业务地址生效，记录时隐去身份信息。

参考 [RFC 3579](https://www.rfc-editor.org/rfc/rfc3579.html) · [RFC 5080](https://www.rfc-editor.org/rfc/rfc5080.html)。
