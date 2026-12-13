---
title: 浏览器能上网，桌面应用却连不上代理
rule_ids: []
protocols: [HTTP, DNS, TCP]
kind: topic
aliases: [PAC, WPAD, 自动代理, 浏览器正常客户端不通, 代理配置, 代理脚本加载失败]
symptoms: 浏览器访问成功，系统服务或桌面客户端超时，切换办公地点后表现不同
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在同一终端分别记录成功和失败的访问，区分发起进程、运行身份、代理来源和目标地址。对照受管代理配置、客户端网络日志和代理入口日志。先确认应用是否支持自动配置，不能根据浏览器设置推断所有进程的选择。

## 排查步骤

1. 依次核对自动配置地址能否解析、配置文件是否成功取得或命中缓存、该业务地址匹配的代理结果。
2. 再看应用实际连接的是目标站点还是代理。
3. 若连接到了代理，核对代理入口是否收到请求以及返回状态。
4. 已收到代理认证挑战时转查代理认证专题。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "dns || http.request || tcp.flags.syn == 1" -T fields -e frame.number -e frame.time_relative -e dns.qry.name -e http.request.method -e ip.dst -e ipv6.dst -e tcp.dstport`

## 正常反例与复测

缓存有效时可能看不到新的脚本下载。内部站点按策略直连、外部站点使用代理也可能符合设计。不要加载来源不明的配置脚本。复测应在原进程和原身份下完成，并对照实际连接目标与预期路径。

参考 [Microsoft WinHTTP 自动代理](https://learn.microsoft.com/en-us/windows/win32/winhttp/winhttp-autoproxy-support)。
