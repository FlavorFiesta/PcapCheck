---
title: 网页首次等待很久，核对 HTTP/3 回退时间
rule_ids: [S18_TCP_CONNECT_TIMEOUT]
protocols: [QUIC, HTTP/3, TCP]
kind: topic
aliases: [QUIC回退, HTTP3回退, UDP443不通, HTTP/3慢]
symptoms: 网站最终用另一种协议打开，首次访问比后续访问慢
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端获取浏览器网络事件、实际协商协议与连接复用状态。抓包同时覆盖同一站点使用的地址族和两种传输方式，并核对代理或服务入口日志。示例按常用端口筛选，其他端口需要按记录调整。

## 排查步骤

1. 以具体页面请求为起点，比较首个数据报、服务器响应、并行连接和最终请求送达时间。
2. 若数据报一直无应答，核对两端是否同时可见。
3. 若已收到响应，查看客户端握手结果和最终选择。
4. 需分开解析耗时与传输协议选择耗时。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "udp.port == 443 || tcp.port == 443" -T fields -e frame.number -e frame.time_relative -e ip.dst -e ipv6.dst -e udp.stream -e tcp.stream -e tcp.flags`

## 正常反例与复测

浏览器可能同时尝试多种路径，取消其中一条并不必然增加等待。仅凭端口不能确定协议或应用是否回退。复测保持同站点和相同缓存条件，对照首个有效响应及用户可见的页面加载时间。

参考 [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html) · [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)。
