---
title: 漫游已完成，为什么还要等几秒才能上网
rule_ids: [S20_DHCP_TIMEOUT]
protocols: [802.11, DHCP, ARP]
kind: topic
aliases: [漫游后没网, 切换AP后断网, 漫游后重新获取IP]
symptoms: 新接入点显示已连接，但语音和网页晚几秒才恢复
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端与新旧接入点的业务出口记录同一次移动，另取控制器的漫游完成时间、授权结果和实际接入网段。若使用集中转发，应在隧道解封装后观察客户端报文，不能仅看接入点上联的外层地址。

## 排查步骤

1. 标记旧路径最后一次有效业务、新路径首次有效业务和中间的认证、地址申请、网关解析事件。
2. 若终端地址保持不变但下行仍走旧出口，核对转发表更新时间。
3. 若网段已变，检查新租约与默认网关是否安装。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "arp || dhcp || eapol" -T fields -e frame.number -e frame.time_relative -e eth.src -e eth.dst -e dhcp.id -e arp.dst.proto_ipv4 -e eap.code`

## 正常反例与复测

同一网段内漫游可继续使用原租约，无需每次重新申请地址。看到新申请也不能说明旧网关主动断开终端。复测同一路线，分别记录无线切换耗时和应用实际中断时间。

参考 [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html)。
