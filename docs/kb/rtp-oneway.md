---
title: RTP 单向音频(仅一个方向有媒体流)
rule_ids: [P15_RTP_ONEWAY]
protocols: [RTP, SIP]
symptoms: 通话听不到对方声音、一方静音、录音只有一半、视频会议单边黑屏
severity: 低(潜在)
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

本地规则只统计采集点能够识别的媒体方向。单端静音、协商保持、返回路径未镜像或解码不完整，都可能表现为仅一个方向有媒体，需结合通话双方的实际听感与端点收发统计判断。

## 判断标准

报文快速分析工具规则 P15(潜在):按 UDP 流聚合带 `rtp.ssrc` 的帧,某流 RTP 只出现在一个方向且帧数 ≥10。SIP 通话先看信令,再看媒体:`sip.Method=="INVITE"` 与 `sdp.media` 确认协商端口。

## 报文证据特征

- 按方向分别记录地址、端口和同步源。不同方向通常使用不同同步源，只筛选一个源不足以判断反向媒体缺失。
- 若两端均应发送，核对实际媒体地址及端口，对照发送端出口、接收端入口与中继日志。
- 呼叫成功应答不保证媒体交付。先验证协商的发送方向与实际讲话时间。

## 排查步骤（PowerShell）

1. 列出 RTP 流与方向:`tshark -r "capture.pcap" -Y "rtp" -T fields -e rtp.ssrc -e ip.src -e udp.srcport -e ip.dst -e udp.dstport -e rtp.p_type | Group-Object | Sort-Object Count -Descending`
2. 核对 SDP 协商端口:`tshark -r "capture.pcap" -Y "sdp.media" -T fields -e frame.number -e sdp.connection_info -e sdp.media -e sdp.media_attr` 对照实际媒体端口是否一致。
3. 在缺失方向的两端(话机侧与出口防火墙侧)分别抓包,确认包「没发出」还是「被丢弃」。
4. 检查防火墙 SIP ALG 是否改写 SDP 造成端口/地址错乱。

## 处置建议

检查端点、地址转换与中继的映射关系。不要仅凭单向镜像修改生产网络策略。复测让两端依次讲话并核对接收、解码及播放计数。参考 [RFC 3264](https://www.rfc-editor.org/rfc/rfc3264.html)。
