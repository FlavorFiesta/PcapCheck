---
title: BGP 会话正常但某个前缀消失
rule_ids: []
protocols: [BGP, IP]
kind: topic
aliases: [BGP撤路, 前缀丢失, 路由黑洞, 路由撤销]
symptoms: 邻居持续在线，只有一个网段在变更后无法访问
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从目标业务地址反查故障时实际命中的前缀和地址族。在路由源、接收邻居与转发节点保留更新记录及变更前后的路由表。若采集从故障后才开始，应补取历史路由事件与策略变更时间。

## 排查步骤

1. 展开更新消息，分别查看撤销项、可达前缀及下一跳变化。
2. 对照接收端是否接受该路由，是否存在其他候选和更具体匹配。
3. 若控制表有路径，继续核查下一跳可达性和转发表安装状态。
4. 对返回方向做同样检查。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "bgp.type == 2" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream -e bgp.type`

## 正常反例与复测

撤销一条路径后可能立即选择备用路径，汇总路由也可能继续覆盖目标。短时没有更新并不代表邻居未通告过。复测以真实目的地址的选路、稳定时长和两个方向的业务结果为准。

参考 [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html)。
