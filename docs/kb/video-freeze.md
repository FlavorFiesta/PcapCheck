---
title: 音频正常但视频定格，查看关键帧反馈
rule_ids: []
protocols: [RTP, RTCP, WebRTC]
kind: topic
aliases: [视频定格, 视频花屏, 关键帧请求, 会议黑屏, PLI]
symptoms: 会议中画面停住或出现马赛克，声音仍连续
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在受影响的观看端记录视频接收、解码与渲染统计，同时保留会议服务器对应下行的转发记录。按参会者、媒体层和同步源识别视频，分开音频与屏幕共享。加密反馈以端点日志为准。

## 排查步骤

1. 先确定画面冻结时视频包是否停止到达，再看接收端是否连续请求可恢复画面。
2. 展开载荷相关反馈确认具体类型，并检查发送端编码日志中的关键帧生成时间。
3. 若接收和解码仍增长而显示停滞，核对渲染负载和窗口状态。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "rtcp.pt == 206 || rtp" -T fields -e frame.number -e frame.time_relative -e rtcp.pt -e rtp.ssrc -e rtp.seq -e rtp.timestamp -e rtp.marker`

## 正常反例与复测

切换发言人、分辨率或新加入会议时可能正常请求关键帧。并非每个反馈包都是丢图提示，媒体标志位也不能通用地识别关键帧。复测比较冻结持续时间和首次可解码画面的到达时刻。

参考 [RFC 4585](https://www.rfc-editor.org/rfc/rfc4585.html)。
