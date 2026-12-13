---
title: 连上 VPN 后内网域名解析到错误地址
rule_ids: [R03_DNS_FAILURE]
protocols: [DNS, VPN]
kind: topic
aliases: [分域解析, 分离DNS, DNS缓存, 解析地址不对, VPN域名解析失败, 内外网解析不一致, 内网域名打不开]
symptoms: 办公网和远程接入返回不同地址，内网短名失败，变更后旧地址仍在使用
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在同一终端记录 VPN 接通前后的解析器、搜索后缀和生效接口。分别检查物理接口与隧道接口，配合单位内部解析器日志。比较完整域名和记录类型，避免将不同后缀补全后的查询当成同一个名称。

## 排查步骤

1. 对齐请求时间，核对响应来源、别名链、返回地址和剩余缓存寿命。
2. 若结果相同但业务连接目标不同，检查应用缓存和代理代解析。
3. 若预期的内部解析器没有收到请求，检查分域策略及路由选择。
4. 若请求已到达但返回旧地址，核对区域更新时间和缓存到期时间。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dns.flags.response == 1" -T fields -e frame.number -e dns.qry.name -e dns.qry.type -e dns.a -e dns.aaaa -e dns.resp.ttl`

## 正常反例与复测

分域解析允许不同来源获得不同答案，负载均衡也可能返回多个合法地址。不要向公网解析器提交内网域名。复测时以同一访问位置的预期地址集和实际业务连通性为准，保留变更前后的时间记录。

参考 [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499.html) · [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308.html)。
