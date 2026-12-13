---
title: 换工位后拿错网段，核对接入 VLAN
rule_ids: [S20_DHCP_TIMEOUT]
protocols: [VLAN, DHCP, ARP]
kind: topic
aliases: [VLAN错误, 拿错网段, 换工位上不了网, 接错网段, VLAN不通, 认证成功上不了网]
symptoms: 搬工位后地址段变化，认证成功却只能访问访客资源
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端记录当前网卡的 MAC、地址、掩码与网关。请网络管理员同时核对接入端口的实际授权结果，并在能保留标签的交换机上联抓取同一终端的流量。准备一台同部门、同接入策略的正常终端作为对照。

## 排查步骤

1. 先在终端侧找到地址申请的事务号，再在上联匹配该事务及源 MAC，查看标签和中继转发的网段。
2. 若认证前后标签发生变化，核对动态分配结果与租约生效时间。
3. 若两台设备标签相同但获配地址段不同，转查中继、服务器作用域和客户端是否仍保留旧租约。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "vlan || dhcp || arp" -T fields -e frame.number -e vlan.id -e eth.src -e dhcp.id -e arp.src.proto_ipv4`

## 正常反例与复测

普通接入口交给终端的帧常不带标签，镜像配置或网卡驱动也可能剥离标签。单点看不到标签不能判断 VLAN 配错。按业务策略确认预期网段后，复测网关和内网应用。

参考 [Wireshark VLAN 采集说明](https://wiki.wireshark.org/CaptureSetup/VLAN/)。
