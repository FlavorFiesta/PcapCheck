---
title: 双栈网站首次打开慢，检查 IPv6 到 IPv4 回退
rule_ids: [S18_TCP_CONNECT_TIMEOUT, S11_HANDSHAKE_RTT]
protocols: [IPv6, IPv4, DNS, TCP]
kind: topic
aliases: [双栈回退, IPv6慢, Happy Eyeballs, 首次打开慢, 网页打不开, 打不开网页, IPv4正常IPv6不通]
symptoms: 同一网站首次访问等待，刷新很快，部分应用只有在双栈环境下卡顿
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从终端首次访问前开始，覆盖实际生效的物理接口和隧道接口。结合浏览器网络时序或应用日志确定目标名称，记录代理、连接复用和缓存状态。代理代建连接时还需要查看代理出口。

## 排查步骤

1. 分别记录 A 与 AAAA 应答时间、两个地址族首次连接尝试、握手完成和应用最终使用的连接。
2. 若地址迟迟没有返回，先查解析。
3. 若 IPv6 已发起但迟迟未完成，核对默认路由、邻居解析和服务端入口。
4. 对比 IPv4 成功时间与用户感知等待是否吻合。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dns.qry.type == 1 || dns.qry.type == 28 || tcp.flags.syn == 1" -T fields -e frame.number -e frame.time_relative -e dns.qry.name -e ip.dst -e ipv6.dst -e tcp.stream -e tcp.flags`

## 正常反例与复测

双栈客户端可能并发尝试并取消落后的连接，单个未完成握手不能证明故障。使用 QUIC 时还要检查 UDP 或客户端事件。复测多次首次访问，比较最终成功连接的时间，避免把缓存命中误当作修复。

参考 [RFC 8305](https://www.rfc-editor.org/rfc/rfc8305.html)。
