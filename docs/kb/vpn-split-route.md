---
title: VPN 已连接，只有部分内网网段不可达
rule_ids: []
protocols: [VPN, IPv4, TCP]
kind: topic
aliases: [VPN部分不通, 分流路由, 地址段重叠, VPN连上不能访问]
symptoms: 远程接入后部分内部地址可用，某个网段始终超时
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

同时检查终端业务接口、隧道虚拟接口和远端网关解封装后的记录。保存连接前后的地址、路由选择结果、企业下发的访问范围以及目标名称最终解析的地址。选取同一接入策略下可用的地址作为对照。

## 排查步骤

1. 先判断应用实际连接哪个地址，再查看该目标的有效路由与策略。
2. 若本地和远端使用重叠网段，检查终端是否在本地链路直接查询邻居。
3. 若已进入隧道，继续核对远端解封装、业务出口和回程是否返回正确的接入地址池。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "arp || tcp.flags.syn == 1 || icmp.type == 3" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e arp.dst.proto_ipv4 -e tcp.dstport -e icmp.code`

## 正常反例与复测

分流策略可能有意让部分地址直接访问。物理网卡上看不到内部明文也可能只是正常封装。复测要比较成功和失败目标的实际出口，并由管理员确认业务范围与授权配置一致。

参考 [RFC 4301](https://www.rfc-editor.org/rfc/rfc4301.html) · [RFC 1812](https://www.rfc-editor.org/rfc/rfc1812.html)。
