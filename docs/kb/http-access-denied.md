---
title: 网页打不开，区分 HTTP 401 和 403
rule_ids: [P33_HTTP_FORBIDDEN]
protocols: [HTTP, HTTPS]
kind: topic
aliases: [HTTP 401, HTTP 403, 401, 403, 打不开网页, 访问被拒绝, 网页打不开, 登录后无权限, Forbidden]
symptoms: 页面能加载但接口报拒绝访问，登录反复跳出，特定用户打不开业务页面
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端浏览器网络面板定位真正失败的请求，并向管理员核对网关与应用访问日志。已有明文 HTTP 抓包时按连接和请求帧配对应答。HTTPS 未解密时无法从加密帧直接读取状态码，避免收集令牌或会话内容。

## 排查步骤

1. 区分是主文档、静态资源还是接口失败。
2. 401 时检查服务端是否提出认证挑战以及后续交互能否成功。
3. 403 时核对返回响应的网关或应用、访问路径、身份对应权限和策略记录。
4. 代理自身要求认证通常返回 407，按代理侧记录另查。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "http.response.code == 401 || http.response.code == 403" -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.response.code -e http.request_in`

## 正常反例与复测

先收到 401 再成功登录可以是正常认证过程。403 不能单独证明密码错误或网络不通。复测要使用原有授权身份访问同一资源，确认最终响应与预期权限相符。当前 S12 不统计这些状态码。

参考 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)。
