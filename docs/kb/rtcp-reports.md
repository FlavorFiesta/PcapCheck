---
title: 双方对丢包率说法不同，读懂 RTCP 接收报告
rule_ids: [P45_RTCP_LOSS]
protocols: [RTCP, RTP]
kind: topic
aliases: [RTCP报告, 丢包率不一致, Receiver Report, 接收报告]
symptoms: 发送方统计正常，接收方却反映持续丢包
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在接收端出口或媒体中继的对应一侧保留多次控制报告，并记录同时段的媒体方向和同步源。先确认谁发送了报告、报告块描述的是谁发送的媒体。混音、转码和转发可能形成独立的统计区间。

## 排查步骤

1. 选择同一个被报告源的连续报告块，比较区间丢失比例、累计丢失和扩展最高序号。
2. 区间比例的原始八位值应除以二百五十六，再换算为百分比。
3. 若区间丢失很高而累计变化小，检查该段实际包数和迟到补包情况。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "rtcp" -T fields -e frame.number -e frame.time_relative -e rtcp.pt -e rtcp.senderssrc -e rtcp.ssrc.identifier -e rtcp.ssrc.fraction -e rtcp.ssrc.jitter`

## 正常反例与复测

报告沿返回方向发送，却描述相反方向的接收体验。短时没有控制报告可能只是采集区间过短或控制流加密。复测按相同起止时间与接收端日志对照，不要直接平均大小不同区间的百分比。

参考 [RFC 3550](https://www.rfc-editor.org/rfc/rfc3550.html)。
