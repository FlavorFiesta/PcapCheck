---
title: 接口间歇性失败，核对 HTTP 429 限流
rule_ids: [P34_HTTP_RATE_LIMIT]
protocols: [HTTP, HTTPS]
kind: topic
aliases: [HTTP 429, 429, 接口限流, 请求过于频繁, Too Many Requests]
symptoms: 批量操作时部分接口被拒绝，等待一段时间后恢复，多名用户同一时间受影响
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在应用客户端记录失败时间、目标接口和业务操作，向管理员核对入口网关与后端服务的请求计数。若流量加密，使用客户端错误记录和授权的服务日志。区分哪个组件实际生成了响应，避免把所有失败都归给同一个服务。

## 排查步骤

1. 按时间对齐成功响应和 429，检查应用是否在失败后密集重试。
2. 若带有 Retry-After，核对客户端实际等待时间。
3. 向服务维护者确认配额的计数范围和恢复窗口，检查多个任务是否共用同一额度。
4. 对照共享出口与独立用户的计数，不能直接从地址推断用户数。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "http.response.code == 429" -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.response.code -e http.request_in`

## 正常反例与复测

短时超过已公布配额后收到拒绝可能符合设计。缺少等待提示也不能排除限流。复测使用获准的正常业务频率，检查退避后是否恢复。不要为了验证而增加压力。当前 S12 仅处理状态码不低于 500 的响应。

参考 [RFC 6585](https://www.rfc-editor.org/rfc/rfc6585.html)。
