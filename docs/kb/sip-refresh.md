---
title: 每次通话到固定时长就断开
rule_ids: []
protocols: [SIP]
kind: topic
aliases: [定时掉话, 会话刷新失败, Session-Expires, 通话半小时断开]
symptoms: 通话在相近时长被释放，重新拨号后又能正常使用
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从首次邀请前开始记录长通话，覆盖至少一次预期刷新和实际断开。向呼叫控制设备索取协商的会话有效期、刷新责任方和释放日志。中间设备重新建立对话时，应分别记录每一段的定时参数。

## 排查步骤

1. 根据最终协商结果确定哪一端应发起刷新。
2. 检查更新请求或再次邀请的发送时间、最终响应及两端是否同时看到成功结果。
3. 若没有协商会话定时器，转查媒体空闲计时、地址转换状态或应用自身的时长限制。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y 'sip.Method == "UPDATE" || sip.CSeq.method == "INVITE" || sip.Method == "BYE"' -T fields -e frame.number -e frame.time_relative -e sip.Call-ID -e sip.CSeq.seq -e sip.CSeq.method -e sip.Status-Code`

## 正常反例与复测

重新邀请也可能用于保持或切换编解码器，不能看到一次就认定已续期。固定时间断开也可能来自业务策略。复测覆盖原断开时间并保留下一轮成功刷新与持续通话记录。

参考 [RFC 4028](https://www.rfc-editor.org/rfc/rfc4028.html)。
