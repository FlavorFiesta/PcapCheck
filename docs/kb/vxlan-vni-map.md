---
title: 同一租户跨主机不通，核对 VNI 和 VLAN
rule_ids: [R05_ARP_CONFLICT]
protocols: [VXLAN, VLAN, ARP]
kind: topic
aliases: [VNI不一致, VNI映射, VXLAN不通, VLAN映射]
symptoms: 虚机同宿主机通信正常，迁移后同网段互访失败
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从发送虚机的接入侧开始，依次观察本端隧道出口、远端隧道入口和接收虚机。对照两端桥域、本地接入标签、隧道标识和预期远端端点。普通虚机接口通常看不到外层封装，需要单独记录。

## 排查步骤

1. 用内层地址和业务事件对应四份记录。
2. 确认本端封装采用的虚拟网络标识，再看远端收到的标识能否映射到预期桥域。
3. 若封装未抵达，转查底层路径。
4. 若已正确解封装，核对本地邻居表、转发表和接入端口。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "vxlan || vlan" -T fields -e frame.number -e frame.time_relative -e vlan.id -e vxlan.vni -e ip.src -e ip.dst -e eth.src -e eth.dst`

## 正常反例与复测

两端本地标签数值可以不同，只要映射到同一预期网络。输出包含内外两层地址时应展开协议树确认层次。复测分别核对同网段双向通信和跨租户隔离，不能以全部地址互通作为成功标准。

参考 [RFC 7348](https://www.rfc-editor.org/rfc/rfc7348.html)。
