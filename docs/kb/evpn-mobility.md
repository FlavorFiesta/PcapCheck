---
title: 虚机迁移后仍往旧主机转发
rule_ids: [R05_ARP_CONFLICT]
protocols: [EVPN, BGP, VXLAN]
kind: topic
aliases: [MAC漂移, EVPN迁移, 旧VTEP, 虚机迁移后不通]
symptoms: 迁移完成后部分远端节点仍向旧端点发送数据
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

按虚拟网络、终端硬件地址与迁移时间，在新旧接入节点和一台仍访问失败的远端节点取证。保存相关的地址通告、远端实际安装的转发表和隧道目的地址。仅有虚机内部抓包无法展示控制面选择。

## 排查步骤

1. 先确认新位置已学习到终端，再检查对应的二类路由更新、移动序列及旧位置通告的变化。
2. 核对远端收到的更新、选中的路径和硬件转发表是否一致。
3. 若远端仍向旧端点封装，记录从收到更新到转发改变的间隔。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "bgp.type == 2 || vxlan" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e bgp.type -e vxlan.vni`

## 正常反例与复测

多归属设计可能允许多个有效出口。单次迁移导致序列变化不等于持续漂移。若同一地址在不同租户出现，应分开分析。复测比较不同远端节点的收敛时间与实际业务恢复时刻。

参考 [RFC 7432](https://www.rfc-editor.org/rfc/rfc7432.html) · [RFC 7348](https://www.rfc-editor.org/rfc/rfc7348.html)。
