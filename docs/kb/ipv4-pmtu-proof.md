---
title: 小请求正常，大文件停住，如何验证路径 MTU
rule_ids: [S09_MTU_BLACKHOLE]
protocols: [IPv4, ICMP, TCP]
kind: topic
aliases: [大文件传不动, PMTU黑洞, 大包不通, 需要分片]
symptoms: 连接成功后首批大段数据反复重发，短请求仍正常
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在发出大段的一端、接收端及路径收窄的接口附近保留双向记录。优先使用网卡外部可核对实际长度的采集点，标注各段接口上限与隧道开销。上传和下载方向需分别确认。

## 排查步骤

1. 找到首个不能继续推进的字节区间，核对对应数据报的实际长度和禁止分片位。
2. 若收到需要分片反馈，展开引用头确认属于该流，再看发送端是否缩小后续报文并收到确认。
3. 若没有反馈，需要在收窄处核对丢弃及错误消息回程。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "icmp.type == 3 && icmp.code == 4 || tcp.analysis.retransmission" -T fields -e frame.number -e frame.time_relative -e ip.len -e ip.flags.df -e icmp.mtu -e tcp.seq_raw -e tcp.len`

## 正常反例与复测

收到反馈后成功调整尺寸属于正常路径发现。大段重传也可能来自普通拥塞，单次探测无响应无法证明黑洞。复测同一方向的小请求与大文件，检查确认号能否超过原停顿位置。

参考 [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191.html)。
