---
title: 保持恢复后只听到一边，核对媒体方向
rule_ids: [P15_RTP_ONEWAY, S42_SIP_MEDIA_REJECT]
protocols: [SIP, SDP, RTP]
kind: topic
aliases: [保持后无声, SDP方向, sendonly, 单向媒体协商]
symptoms: 呼叫保持前声音正常，恢复后只有一方能听到
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在信令入口和双方媒体出口分别收集保持前、保持中及恢复后的记录。若有媒体中继，请分别确认两条链路的地址、端口与有效协商版本。加密场景向终端取得会话描述与实际媒体收发统计。

## 排查步骤

1. 定位每一轮有效提议与应答，对照音频媒体行的方向属性及连接地址。
2. 按发出描述的一方解释发送、接收和暂停状态。
3. 恢复后若仍协商为单向，核查终端状态。
4. 若双方已恢复双向，检查实际媒体是否发往新的端口。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "sdp" -T fields -e frame.number -e frame.time_relative -e sip.Call-ID -e sip.CSeq.seq -e sdp.media -e sdp.media.port -e sdp.media_attr`

## 正常反例与复测

保持音乐、单向广播或主动静音时单侧有流量可能符合预期。未被接受的提议不能直接当作当前状态。复测时安排两端依次讲话，并分别确认对方收到媒体和扬声器实际出声。

参考 [RFC 3264](https://www.rfc-editor.org/rfc/rfc3264.html)。
