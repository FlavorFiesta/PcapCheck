---
title: 语音正常，自动语音菜单却不识别按键
rule_ids: []
protocols: [RTP, SDP]
kind: topic
aliases: [DTMF失败, 按键不识别, 电话按键无效, telephone-event]
symptoms: 通话清楚，但测试菜单漏按或重复识别按键
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

仅使用授权的非敏感测试菜单。对照终端出口、媒体网关两侧和菜单服务的识别记录，避免采集真实密码或验证码。先确认双方约定的是带内音频、信令通知还是媒体流内的电话事件。

## 排查步骤

1. 从会话描述确认事件对应的动态载荷类型。
2. 按同步源与事件起始时间戳分组，检查持续时间是否推进、结束标志是否到达。
3. 若跨越转码设备，分别核对两侧协商和接收端实际采用的方式。
4. 若记录加密，改用网关的事件统计。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "rtpevent || sdp" -T fields -e frame.number -e frame.time_relative -e rtp.ssrc -e rtp.p_type -e rtp.timestamp -e rtpevent.end_of_event -e rtpevent.duration`

## 正常反例与复测

一个按键可以由多个事件包描述，结束包也可能重复发送。不能按报文总数推算用户按键次数。复测用间隔明确的测试序列，对照每次输入是否只触发一次菜单动作，并仅保存汇总结果。

参考 [RFC 4733](https://www.rfc-editor.org/rfc/rfc4733.html)。
