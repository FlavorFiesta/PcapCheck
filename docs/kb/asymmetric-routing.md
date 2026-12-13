---
title: 请求和回包不走同一条路，如何确认影响
rule_ids: [S18_TCP_CONNECT_TIMEOUT]
protocols: [TCP, IP]
kind: topic
aliases: [非对称路由, 回程路由, 去程正常回程不通, 只见单向流量]
symptoms: 服务端已应答，客户端仍持续重试，边界一侧只见单向报文
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

分别在客户端、服务端和两条可能的边界链路记录同一组连接。由管理员提供正反向实际转发表、源地址校验和有状态设备会话日志。若存在地址转换，先建立两侧地址端口映射。

## 排查步骤

1. 以客户端发起的握手为锚点，确认请求到达服务端及应答离开的时间。
2. 沿返回方向逐段寻找相同的确认关系，并检查回包实际经过的设备是否具有对应会话。
3. 若某段看不到报文，先核对镜像是否覆盖真实出口和正确方向。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp.flags.syn == 1 || tcp.flags.reset == 1" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.seq_raw -e tcp.ack_raw`

## 正常反例与复测

多出口网络可以正常采用不对称转发。仅在一台设备上缺少回包不能证明路径丢包，也不应据此放宽访问限制。复测需在两个端点确认握手完成，并核对实际经过的路径及策略结果。

参考 [RFC 3704](https://www.rfc-editor.org/rfc/rfc3704.html) · [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.html)。
