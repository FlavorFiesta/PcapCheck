---
title: 登录后一直跳转，排查重定向循环
rule_ids: []
protocols: [HTTP, HTTPS]
kind: topic
aliases: [重定向循环, 302循环, 重定向次数过多, 登录循环, ERR_TOO_MANY_REDIRECTS, 无限跳转]
symptoms: 登录页面与业务首页来回切换，浏览器提示重定向次数过多
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在浏览器保留一次完整导航的请求记录，并对照入口网关、身份服务和应用日志。已授权的明文抓包可按状态码定位跳转响应。加密会话用浏览器时序补足信息。记录时只保留主机名与必要路径，去除查询参数中的凭据。

## 排查步骤

1. 从首次访问起按顺序列出响应状态、目标位置和下一次请求。
2. 找出首次重复的路径组合。
3. 协议来回变化时，核对反向代理传递的原始协议与外部访问地址。
4. 反复返回登录页时，检查会话是否建立、跳转后的域与路径是否适用，并对照身份回调日志。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "http.response.code in {301, 302, 303, 307, 308}" -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.response.code -e http.request_in`

## 正常反例与复测

单次跳到安全入口或经过几次统一登录跳转可以正常。多个相同状态码不足以证明循环，需看是否重复访问相同目标且没有业务进展。复测从原入口开始，确认最终到达目标页面并能完成原操作。

参考 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)。
