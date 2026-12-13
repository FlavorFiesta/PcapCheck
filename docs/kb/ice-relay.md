---
title: 会议一直连接中，分辨直连检查和 TURN 中继
rule_ids: []
protocols: [WebRTC, STUN, TURN]
kind: topic
aliases: [ICE失败, TURN中继, WebRTC连接失败, 会议一直连接中]
symptoms: 能登录会议室，却长时间没有音视频，换网络后恢复
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在故障终端导出获准的连接统计，记录候选类型、最终选中的地址对和连接状态变化。结合中继服务日志与终端接口报文，分别检查信令完成时间、连通性检查和实际媒体起始时间。分享时隐去账号和临时标识。

## 排查步骤

1. 先核查双方是否交换了可用候选，再按请求与响应观察哪些候选检查成功。
2. 使用中继时分开查看分配、权限维护和后续媒体字节数。
3. 若已选定路径仍无媒体，继续确认加密协商和收发方向。
4. 加密中继流量可能无法直接解码。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "stun" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e udp.srcport -e udp.dstport -e stun.type`

## 正常反例与复测

多个候选同时检查时部分失败很常见。最终选择中继也可能符合网络设计。一次绑定成功不能证明持续双向通话可用。复测以最终选中路径稳定、双向媒体计数增长和实际通话恢复为准。

参考 [RFC 8445](https://www.rfc-editor.org/rfc/rfc8445.html) · [RFC 8656](https://www.rfc-editor.org/rfc/rfc8656.html)。
