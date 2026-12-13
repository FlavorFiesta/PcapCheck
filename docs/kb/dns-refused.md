---
title: DNS 返回 REFUSED，检查解析权限与请求来源
rule_ids: [S27_DNS_REFUSED]
protocols: [DNS, UDP, TCP]
kind: topic
aliases: [DNS拒绝, REFUSED, DNS返回5, RCODE 5, 解析被拒绝]
symptoms: 同一域名在办公区能解析，访客区收到拒绝响应
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从客户端实际使用的解析接口取证，记录应用发起请求的时间和所选 DNS 服务器。若经过中间转发器，请管理员对照转发器两侧记录和解析器查询日志，区分哪个节点发出了拒绝响应。

## 排查步骤

1. 用端点、事务号、查询名和记录类型将回答与请求配对。
2. 返回码 5 表示处理该请求被拒绝。
3. 对照同一解析器下获准访问的终端，核查服务器看到的来源网段、递归权限和域名策略。
4. 经过地址转换时，解析器看到的地址可能与终端地址不同。
5. 只在单位批准的解析环境中复测内网名称。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dns.flags.response == 1 && dns.flags.rcode == 5" -T fields -e frame.number -e dns.id -e dns.qry.name -e dns.qry.type -e dns.flags.rcode -e ip.src -e ipv6.src`

## 正常反例与复测

受限区域拒绝递归查询可能符合设计。REFUSED 与超时、域名不存在及服务器处理失败应分开记录，当前 R03 不检测返回码 5。以授权终端能获得预期记录、其他访问边界保持正常为复核依据。

参考 [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html)。
