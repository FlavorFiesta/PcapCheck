---
title: 拿不到 IP，定位 DHCP 中继与地址池
rule_ids: [S20_DHCP_TIMEOUT, R06_DHCP_FAILURE]
protocols: [DHCP, UDP, VLAN]
kind: topic
aliases: [拿不到IP, 无法获取IP, 没有IP, DHCP中继, DHCP没有Offer, 地址池耗尽, 169.254, DHCP无响应]
symptoms: 只见 DISCOVER，换到其他楼层能获取地址，终端出现自分配地址
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从终端刚接入时开始观察，同时在中继的客户端侧和服务器侧取证。由管理员确认这个网段是否需要中继，记录预期的服务器、作用域和故障时间。服务器端只看客户端的源 IP 容易漏掉经过中继转发的请求。

## 排查步骤

1. 按事务号和客户端硬件地址匹配 DISCOVER。
2. 中继入口可见而服务器侧未见时，检查接入网段、转发目标和路径。
3. 服务器已收到时核对中继地址与作用域，再查地址池剩余数量和分配日志。
4. 若服务器发出 OFFER，依次确认中继是否收到、是否送回客户端，最后核对 REQUEST 和 ACK。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dhcp" -T fields -e frame.number -e dhcp.id -e dhcp.hw.mac_addr -e dhcp.option.dhcp -e dhcp.ip.relay -e dhcp.option.dhcp_server_id`

## 正常反例与复测

同网段直接分配时中继地址可以为零。终端只见重试无法证明地址池耗尽。若已有 NAK，应转查旧租约或网段变更。复测要确认终端最终安装了正确的地址、默认路由和 DNS。

参考 [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.html)。
