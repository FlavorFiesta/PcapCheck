---
title: 小域名能解析，大响应截断后 TCP 查询失败
rule_ids: [S19_DNS_TIMEOUT, S10_DNS_SLOW, P28_DNS_TRUNCATED]
protocols: [DNS, TCP, UDP]
kind: topic
aliases: [DNS截断, TCP 53, TC位, DNS转TCP, 大域名解析失败, UDP转TCP]
symptoms: 小型查询正常，记录集较大的名称超时，接到截断响应后没有完整答案
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端与递归服务器之间同时保留 UDP 和 TCP 两种传输。必要时由管理员在解析器出口再取一份记录。客户端到递归服务器和递归服务器到上游是两段独立交换，不能假定两段都使用相同传输方式。

## 排查步骤

1. 先定位截断标志置位的 UDP 应答，再按查询名、类型和时间找后续 TCP 查询。
2. 若只见新连接尝试，核实对端是否收到及回包是否可达。
3. 若连接已建立，继续检查查询和完整答案是否出现。
4. 已有连接可被复用，不能强制要求每次都出现新握手。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dns.flags.truncated == 1 || tcp.port == 53" -T fields -e frame.number -e frame.time_relative -e dns.qry.name -e dns.qry.type -e dns.flags.truncated -e tcp.stream -e tcp.flags`

## 正常反例与复测

截断本身是协议允许的反馈。随后及时取得完整答案且业务正常时无需报障。还要区分 DNS 截断标志与抓包工具截短帧。复测同一记录集，记录从首次请求到最终有效应答的耗时。

参考 [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html) · [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766.html)。
