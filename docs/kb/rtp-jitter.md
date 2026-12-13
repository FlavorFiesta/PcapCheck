---
title: 没有明显缺包，语音仍忽快忽慢
rule_ids: []
protocols: [RTP, RTCP]
kind: topic
aliases: [RTP抖动, jitter, 抖动缓冲, 语音卡顿]
symptoms: 接收端序号基本连续，播放时却时断时续
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在接收端尽量靠近播放设备的位置记录到达时间，同时读取协商的媒体时钟频率、抖动缓冲深度和迟到丢弃统计。若需要比较发送节奏，另取发送端同一方向的流量。优先选择连续讲话时段。

## 排查步骤

1. 在同一同步源和时钟频率内，把相邻媒体时间戳差换算为秒，与实际到达间隔比较。
2. 检查偏差是否持续累积或集中在短时突发。
3. 接收报告的抖动值按媒体时钟单位表示，不能直接当毫秒。
4. 将异常时段与缓冲见底和用户听感对齐。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "rtp" -T fields -e frame.number -e frame.time_relative -e rtp.ssrc -e rtp.seq -e rtp.timestamp -e rtp.p_type`

## 正常反例与复测

静音抑制可能使发送间隔变长，媒体时间戳也会相应推进。单次间隔偏大不能代替标准抖动估计。复测应保持编码和分包方式一致，核对缓冲丢弃量与端到端延迟是否同时改善。

参考 [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html) · [RFC 3551](https://www.rfc-editor.org/rfc/rfc3551.html)。
