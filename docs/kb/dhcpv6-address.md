---
title: DHCPv6 已应答却没有可用地址
rule_ids: [S37_DHCPV6_STATUS]
protocols: [IPv6, DHCPv6, UDP]
kind: topic
aliases: [DHCPv6失败, DHCPv6无响应, NoAddrsAvail, IPv6拿不到地址, DHCPv6续租]
symptoms: 仅取得 DNS 等参数，地址申请反复重试，或收到应答后仍未配置地址
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端接口观察接入过程，并对照所在网段的地址分配设计。需要中继时，向管理员索取中继上下游及服务器日志，确认客户端标识、接口和时间一致。服务器侧的中继封装要展开查看内部消息。

## 排查步骤

1. 先区分仅请求配置信息与申请地址。
2. 对每轮交换按事务号配对，再结合客户端标识和地址关联标识串起不同轮次。
3. 检查应答里的地址、有效寿命和状态码。
4. 若提示没有可用地址，核对服务器选中的链路和地址池。
5. 若地址已经下发，检查终端接受结果与重复地址检测。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dhcpv6" -T fields -e frame.number -e frame.time_relative -e ipv6.src -e ipv6.dst -e dhcpv6.msgtype -e dhcpv6.xid`

## 正常反例与复测

只请求配置信息时没有地址选项可以正常。快速提交允许从请求发现直接得到最终应答。默认路由需另查路由器通告。复测时按预期模式检查地址、解析参数和路由，不能套用 IPv4 的四步流程。

参考 [RFC 9915](https://www.rfc-editor.org/rfc/rfc9915.html)。
