---
title: 通话断字，区分 RTP 序号缺口、迟到与乱序
rule_ids: [P44_RTP_SEQUENCE_GAPS]
protocols: [RTP, UDP]
kind: topic
aliases: [RTP丢包, 语音断字, RTP乱序, 序号跳变]
symptoms: 用户听到短暂缺字，媒体列表出现序号跳跃
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在发送端出口和接收端入口同时记录同一段连续讲话，保留故障前后的媒体帧和接收端统计。若经过媒体服务器，先确认它是否重新产生序号。动态端口未解码时核对信令协商，不能把任意数据报直接算作语音。

## 排查步骤

1. 按方向和同步源分别检查序号，处理从最大值回到零的正常回绕。
2. 先等后续帧到齐，再判断缺口是否被迟到包填补。
3. 若发送端可见而接收端持续缺失，结合采集丢帧统计和接收报告缩小范围。
4. 迟到但未播放需检查缓冲丢弃。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "rtp" -T fields -e frame.number -e frame.time_relative -e rtp.ssrc -e rtp.seq -e rtp.timestamp -e rtp.p_type`

## 正常反例与复测

序号先后为一百、一百零二、一百零一时，最终没有缺号。流切换与源重启也可能改变起点。复测分别记录最终缺失、迟到和实际听感，不能用第一次看到的跳号计算最终丢包率。

参考 [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html)。
