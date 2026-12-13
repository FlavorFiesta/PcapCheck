---
title: OSPF 邻居停在双向或数据库交换阶段
rule_ids: []
protocols: [OSPF, IPv4]
kind: topic
aliases: [OSPF邻居起不来, ExStart, Exchange卡住, 2-Way]
symptoms: 能看到邻居发现报文，但邻接无法达到预期状态
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在相邻路由器的同一链路两端保留双向记录并对照接口状态。先确认使用的是第二版协议、网络类型及指定路由器角色。记录两端区域、接口上限、邻居状态变化和故障时间，不采集无关配置。

## 排查步骤

1. 先看发现报文中的邻居清单能否互相确认，再核对区域与定时参数。
2. 若进入数据库描述交换后反复重发，比较接口上限字段、主从协商和序列变化。
3. 若描述交换正常，继续检查链路状态请求、更新与确认是否配对。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "ospf" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e ospf.msg -e ospf.srcrouter -e ospf.area_id`

## 正常反例与复测

广播网中两台均非指定或备用指定路由器的设备可以正常停在双向状态。看到上限差异也应结合拒绝日志判断。复测按预期角色验证邻接状态、数据库同步及业务路由是否安装。

参考 [RFC 2328](https://www.rfc-editor.org/rfc/rfc2328.html)。
