---
title: 双向都有加密媒体，仍然听不到声音
rule_ids: []
protocols: [SRTP, RTP, DTLS]
kind: topic
aliases: [SRTP无声, 双向有包无声音, 媒体解码失败, 加密语音]
symptoms: 通话成功并且两侧都有数据，播放设备仍无声
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在接收端获取实际媒体连接、加密上下文建立结果和播放设备统计。对照媒体中继两侧的流量与协商时间，先确认当前选中的媒体路径。只使用获准的诊断计数，无需导出会话密钥或真实通话内容。

## 排查步骤

1. 沿接收链依次核对网络收到的包数、媒体保护校验通过数、解码成功数和播放帧数。
2. 若网络持续收到但校验计数异常，核对协商结果和流切换时间。
3. 若解码正常而播放不增长，检查静音状态与音频输出设备。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dtls || rtp" -T fields -e frame.number -e frame.time_relative -e udp.srcport -e udp.dstport -e rtp.ssrc -e rtp.seq`

## 正常反例与复测

加密媒体可能只被识别为普通数据报。能看到媒体头不等于载荷可解码，持续有流量也可能只是静音内容。复测使用无敏感内容的测试音，按两端实际播放结果确认，并保留各阶段计数差值。

参考 [RFC 3711](https://www.rfc-editor.org/rfc/rfc3711.html)。
