---
title: 负载均衡后部分请求报 502 或 504
rule_ids: [S12_HTTP_5XX]
protocols: [HTTP, TCP, TLS]
kind: topic
aliases: [负载均衡异常, 后端节点异常, 代理回源超时, 偶发502]
symptoms: 访问同一入口时部分请求成功，另一些在固定等待后失败
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在负载均衡入口和回源出口同时记录一批成功及失败的请求。根据获准的请求标识与时间对照网关日志中的实际后端、连接复用、重试和处理耗时。若采用加密连接，使用两端日志确认状态码。

## 排查步骤

1. 分别比较客户端到入口、入口到后端两段的建连、请求转发和响应时间。
2. 若失败集中于某个节点，核对该节点的连接队列、应用错误及健康检查路径。
3. 若每个节点都在相似等待后失败，对照网关超时和共同依赖耗时。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "http.response.code == 502 || http.response.code == 504 || tcp.flags.reset == 1" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream -e tcp.flags.reset -e http.response.code`

## 正常反例与复测

健康检查通过只代表被检查的路径当时可用。代理生成的错误也不能直接归到后端进程。两段连接的序号可以完全不同。复测应保留各节点的成功率、重试次数和最终用户等待时间。

参考 [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html)。
