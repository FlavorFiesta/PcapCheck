---
title: 网络、主机或端口不可达，读懂 ICMP 返回
rule_ids: [S18_TCP_CONNECT_TIMEOUT, S30_DEST_UNREACHABLE]
protocols: [ICMP, IPv4, UDP, TCP]
kind: topic
aliases: [ICMP不可达, 主机不可达, 目标网络不可达, 端口不可达, 策略拒绝, Destination Unreachable]
symptoms: 业务立即返回不可达，UDP 请求收到错误，跨网段访问被拒绝
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在发起请求的终端观察错误帧及其前后的原始业务流量。需要定位具体设备时，对照相关路由器或网关的同一时段日志。在地址转换两侧取证时，先记录原始和转换后的地址端口对应关系。

## 排查步骤

1. 展开错误帧内引用的原始报文头，按协议、地址和端口匹配请求，避免把其他应用的错误算进来。
2. IPv4 类型 3 的代码 0、1、3 分别提示网络、主机和端口不可达。
3. 代码 13 表示管理策略禁止通信，可按时间与策略日志核实。
4. 代码 4 需要另查路径 MTU。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "icmp.type == 3" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e icmp.code -e udp.dstport -e tcp.dstport`

## 正常反例与复测

一次不可达只描述该次转发或投递结果。收到端口不可达时先确认目标服务当时是否应答，不能直接判定整台主机离线。未收到错误也不能证明路径畅通。复测时比较同一业务请求能否收到预期应答。

参考 [RFC 792](https://www.rfc-editor.org/rfc/rfc792.html) · [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812.html)。
