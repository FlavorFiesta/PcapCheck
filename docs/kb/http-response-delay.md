---
title: 网页打开慢，分开看建连、等待响应和下载
rule_ids: [S11_HANDSHAKE_RTT, S10_DNS_SLOW, P36_HTTP_SLOW]
protocols: [HTTP, HTTPS, TCP]
kind: topic
aliases: [网页打开慢, 首字节慢, TTFB, 接口响应慢, 页面加载慢, 业务慢, 慢请求]
symptoms: 连接很快建立但页面长时间空白，接口偶发长等待，大文件下载慢
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端记录一次慢请求和一次同资源的正常请求，保留浏览器网络时序。对照代理入口及应用日志，记录各采集点的时钟误差。加密或多路复用时，以客户端请求标识和服务端追踪记录配对，不按整条连接估算单次请求。

## 排查步骤

1. 分别比较解析、连接建立、握手、请求发完到首个响应字节及正文接收的耗时。
2. 明文 HTTP 的请求关联和响应时差可帮助定位候选请求。
3. 等待长时，将代理排队、回源和应用处理日志对齐。
4. 首字节很快而下载慢时，再查正文大小、接收窗口与重传。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "http.request || http.response" -T fields -e frame.number -e frame.time_relative -e tcp.stream -e http.request_in -e http.response.code -e http.time`

## 正常反例与复测

复用连接时可以没有新握手。抓包点的请求响应时差还含路径和代理开销，不能等同于后端执行时间。复测应保持缓存条件和请求大小相近，比较最慢阶段是否真正缩短。

参考 [Wireshark HTTP 字段](https://www.wireshark.org/docs/dfref/h/http.html)。
