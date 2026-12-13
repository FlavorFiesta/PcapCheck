---
title: 租约到期前后断网，检查 DHCP 续租
rule_ids: [R06_DHCP_FAILURE, S20_DHCP_TIMEOUT]
protocols: [DHCP, UDP]
kind: topic
aliases: [续租失败, DHCP续约, 租约到期, 定时断网, DHCP续租, 每隔几小时断网]
symptoms: 首次获取地址成功，使用一段时间后周期性失联，重新接入短暂恢复
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端查看租约起止时间，尽量覆盖上一次 ACK 到本次失联的关键时段。另取原分配服务器的日志。若中间有中继，同时检查客户端所在网段与服务器侧记录。不要在远程会话中释放当前租约来制造故障。

## 排查步骤

1. 按终端和事务匹配 REQUEST、ACK 或 NAK。
2. 先看续租阶段向原服务器的单播能否到达，再看进入重绑定阶段后是否向其他服务器广播请求。
3. 若单播始终无应答但广播能成功，重点对照两者的转发路径。
4. 若已有 ACK，检查地址、租期和终端是否采纳了新的配置。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dhcp.option.dhcp == 3 || dhcp.option.dhcp == 5 || dhcp.option.dhcp == 6" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e dhcp.id -e dhcp.option.dhcp -e dhcp.option.ip_address_lease_time`

## 正常反例与复测

续租常直接从 REQUEST 开始，没有 DISCOVER 和 OFFER 并不异常。单次请求无响应也不等于租约已失效。复测应跨过原故障时点，验证租约向后延长并观察现有业务是否继续可用。

参考 [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html)。
