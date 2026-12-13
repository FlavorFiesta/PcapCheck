---
title: 分机反复注册，区分认证挑战与注册过期
rule_ids: [S43_SIP_REGISTER_DENIED]
protocols: [SIP]
kind: topic
aliases: [SIP注册失败, REGISTER失败, 分机离线, 注册过期]
symptoms: 分机周期性显示离线，外呼可用但呼入找不到终端
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在分机到注册服务器的信令路径上取证，并对照服务器的有效绑定和刷新日志。若中间有会话边界设备，区分内外两段注册。信令加密时查看已授权的终端事件，记录时隐去号码、认证头和用户标识。

## 排查步骤

1. 按注册标识和请求序号匹配每次请求与最终响应。
2. 检查首次挑战后是否出现新的请求并成功，结合返回的联系人有效期核对下一次刷新。
3. 若服务器已接受刷新但仍无法呼入，核对呼入时选择的联系人与当前可达路径。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y 'sip.CSeq.method == "REGISTER"' -T fields -e frame.number -e frame.time_relative -e sip.Status-Code -e sip.CSeq.seq -e sip.Call-ID -e sip.Expires`

## 正常反例与复测

首次收到认证挑战后成功注册可能完全正常。主动注销也会使绑定失效。仅凭一次成功响应不能证明下一周期仍可达。复测跨过原失效时点，验证刷新记录及一次获准的双向试呼。

参考 [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html)。
