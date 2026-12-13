---
title: 代理反复要求登录，检查 HTTP 407
rule_ids: [S35_PROXY_CHALLENGE]
protocols: [HTTP, Proxy]
kind: topic
aliases: [HTTP 407, 407, 代理认证失败, 代理要求登录, Proxy Authentication Required]
symptoms: 代理弹窗反复出现，浏览器成功但后台服务无法通过代理，隧道建立失败
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端到显式代理的一段取证，核对代理地址和故障程序。结合代理入口日志查询同一时段的处理结果。若客户端到代理的连接本身已加密，需使用获准的应用诊断记录，不能根据远端网站的流量猜测代理应答。

## 排查步骤

1. 定位 407 后沿同一连接或紧接着的新连接检查后续请求。
2. 对照代理提出的认证方式与应用支持情况，再看最终是否成功建立隧道或收到业务响应。
3. 若始终返回 407，按运行身份、代理策略与时间检查认证日志。
4. 应用服务器返回的 401 应单独处理。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "http.response.code == 407 || http.request" -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.request.method -e http.response.code -e http.request_in`

## 正常反例与复测

首次提出挑战随后成功可以是预期流程。隧道建立成功也不代表站点登录已完成。排障记录只保留状态码、时间和连接编号，避免复制授权头。复测用原应用检查最终业务响应及弹窗是否消失。

参考 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)。
