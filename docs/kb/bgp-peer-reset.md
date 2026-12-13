---
title: BGP 邻居周期性断开又恢复
rule_ids: [S46_BGP_NOTIFICATION]
protocols: [BGP, TCP]
kind: topic
aliases: [BGP邻居震荡, BGP断开, Hold Timer, BGP会话重置]
symptoms: 路由邻居反复重新建立，多条业务路由同时短暂消失
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

从邻居双方保留故障前后的控制连接记录，覆盖最后一批正常消息、断开与重建。取得设备邻居状态变化原因、协商的保持时间和当时的处理负载。若只在中间镜像观察，需确认两个方向都经过该接口。

## 排查步骤

1. 按连接区分正常保持消息、路由更新、通知和底层连接关闭。
2. 找到最先报告异常的一侧，比较它最后收到的有效消息与本地超时记录。
3. 若对端持续发出而本端未见，检查传输路径。
4. 若报文已达，继续核对本地处理延迟。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "bgp || tcp.port == 179" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream -e tcp.flags -e bgp.type`

## 正常反例与复测

路由更新也可维持会话，缺少某一次保持消息不一定触发超时。计划维护同样会引起会话重建。复测应覆盖多个原故障周期，分别确认邻居稳定、前缀重新安装和业务实际恢复。

参考 [RFC 4271](https://www.rfc-editor.org/rfc/rfc4271.html)。
