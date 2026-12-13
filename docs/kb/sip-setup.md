---
title: 拨号后很久才响铃，拆解呼叫建立时间
rule_ids: [S25_SIP_SERVER_FAILURE]
protocols: [SIP, SDP]
kind: topic
aliases: [响铃慢, 呼叫建立慢, 拨号没反应, 早期媒体]
symptoms: 拨号后长时间静音，对端最终能正常接听
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在主叫终端、呼叫控制服务器及被叫侧分别记录同一通测试呼叫。同步记录用户拨号、实际响铃和接听的时间。跨越信令网关时，请管理员提供两侧会话标识的对应关系，避免只按号码拼接不同呼叫。

## 排查步骤

1. 从首个邀请开始，分段比较请求到达、临时响应、最终响应和后续媒体的时间。
2. 若请求到达服务器后很久才转发，核对号码解析和路由选择。
3. 若被叫已响铃而主叫无回铃音，核对早期媒体协商与本地回铃策略。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y 'sip.CSeq.method == "INVITE"' -T fields -e frame.number -e frame.time_relative -e sip.Call-ID -e sip.CSeq.seq -e sip.Status-Code`

## 正常反例与复测

临时响应只表明当前处理进展，不保证用户已经听见声音。分支呼叫还可能产生多组响应。复测应分别记录首个进展提示、实际响铃和接通时间，分开报告网络等待和人工接听时间。

参考 [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)。
