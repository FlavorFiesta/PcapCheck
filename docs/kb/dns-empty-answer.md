---
title: DNS 应答成功却没有地址，区分 NODATA 与转介
rule_ids: [R03_DNS_FAILURE]
protocols: [DNS]
kind: topic
aliases: [NODATA, DNS空回答, DNS无答案, NOERROR无记录, 没有AAAA记录, 域名解析为空]
symptoms: 查询返回 NOERROR，应用仍提示找不到地址，部分域名只有一种地址记录
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端与实际使用的递归解析器之间取证。先确定应用请求的是 IPv4 地址、IPv6 地址还是某个服务记录。若业务使用加密解析，改看授权的客户端解析日志或递归服务器日志，不能从加密载荷判断返回内容。

## 排查步骤

1. R03 遇到返回码 2 或 3 时会提示解析失败。
2. 返回码为零时继续展开答案和权威区。
3. 若只有别名，沿别名链核对最终名称的目标类型。
4. 结合权威区的 SOA、NS 和后续查询，区分名称存在但缺少所需类型的记录与需要继续查询的转介。
5. 对照内部区域数据及否定缓存的有效期，记录最后一次变更时间。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dns.flags.response == 1 && dns.flags.rcode == 0" -T fields -e frame.number -e dns.id -e dns.qry.name -e dns.qry.type -e dns.count.answers -e dns.count.auth_rr`

## 正常反例与复测

仅提供 IPv4 的服务没有 AAAA 记录很常见。答案数为零不能直接认定域名不存在，也不能单凭一个空回答确认故障。复测应检查应用实际要求的地址类型，并确认返回地址可用于建立连接。

参考 [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html)。
