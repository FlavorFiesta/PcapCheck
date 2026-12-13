---
title: DNS 解析失败(SERVFAIL / NXDOMAIN)
rule_ids: [R03_DNS_FAILURE]
protocols: [DNS]
aliases: [网页打不开, 打不开网页, 上不了网, DNS故障, 域名打不开]
symptoms: 部分网站打不开、内网系统域名解析失败、报「无法找到服务器」
severity: 高(确诊)
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

DNS 返回码记录服务器对当前查询的答复。SERVFAIL 表示服务器未能完成查询。NXDOMAIN 表示在当前解析视图下名称不存在。应核对客户端使用的解析器、查询后缀和域名拼写。见 [RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.1)。

## 判断标准

R03 在响应的 `dns.flags.rcode` 为 2 或 3 时命中。即使同一域名反复收到 SERVFAIL，也无法仅凭返回码判定递归链路故障。

## 报文证据特征

- 过滤器 `dns.flags.rcode==3` 或 `dns.flags.rcode==2`;响应帧 `dns.flags.response==1`。
- 用事务 ID、查询名、类型和端点配对请求与应答，检查响应来源和答案记录。
- NXDOMAIN 前若出现同一 qname 的多次重复查询,说明客户端在重试。

## 排查步骤

1. 列出失败查询:`tshark -r <文件>.pcap -Y "dns.flags.rcode==2 || dns.flags.rcode==3" -T fields -e frame.number -e dns.qry.name -e dns.flags.rcode -e ip.src -e ip.dst`
2. 区分内网域与公网域失败:`tshark -r <文件>.pcap -Y "dns.flags.rcode==3" -T fields -e dns.qry.name` 检查后缀。
3. 对照组织批准的同一解析视图，检查失败时段的返回码。已有授权的观测点可用 `tshark -i <网卡> -f "port 53" -Y "dns.flags.rcode!=0" -c 20`。不要把内网域名发给公网 DNS。
4. 对 SERVFAIL 核查解析器日志、区域配置和条件转发，必要时对照上游请求与应答。

## 处置建议

先核对域名拼写与存活;内网专用域名必须由内网 DNS 服务(或转发/条件转发)应答,客户端配置改指内网 DNS;SERVFAIL 检查递归服务器负载、上游与 DNSSEC 时钟;必要时增加本地缓存与备用 DNS。
