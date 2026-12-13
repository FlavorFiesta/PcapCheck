---
title: 接通几秒后挂断，检查最终响应和 ACK
rule_ids: []
protocols: [SIP, UDP]
kind: topic
aliases: [接通后断线, SIP ACK丢失, 200 OK重传, 接通后自动挂断]
symptoms: 刚接通就中断，信令中同一成功响应重复出现
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在呼叫双方或信令网关两侧取证，至少覆盖邀请、应答与实际释放。把每条信令腿分开，依据会话标识、双方标签和序号配对。若只有终端日志，需说明能够确认的仅是该端收发状态。

## 排查步骤

1. 先确认重复的成功响应属于邀请请求，再检查对应确认是否发出并抵达应答端。
2. 若一端已经发出而另一端未见，检查对话内目标地址与实际转发路径。
3. 若确认已送达，再核对谁先发起释放以及设备记录的原因。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y 'sip.Status-Code == 200 || sip.Method == "ACK" || sip.Method == "BYE"' -T fields -e frame.number -e frame.time_relative -e sip.Call-ID -e sip.CSeq.method -e sip.CSeq.seq -e sip.Status-Code`

## 正常反例与复测

注册成功或挂断成功也会返回相同状态码，不需要按邀请事务寻找确认。多分支应答也可能有不同标签。不能只凭通话持续秒数定因。复测时确认完整对话建立且媒体持续双向可用。

参考 [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)。
