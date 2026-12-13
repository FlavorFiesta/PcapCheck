---
title: 接口未掉线，BFD 却反复报告中断
rule_ids: [S48_BFD_DOWN]
protocols: [BFD, UDP]
kind: topic
aliases: [BFD震荡, BFD超时, BFD Down, 快速检测误报]
symptoms: 物理端口持续在线，路由会话却在短时间内反复切换
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在检测会话的两端分别记录控制包，并取得设备会话模式、状态原因、协商间隔和处理负载。区分单跳、多跳及回声机制，先确认抓包点确实能观察到目标会话。优先保留故障前后的高精度时间戳。

## 排查步骤

1. 按会话标识和方向分别计算相邻接收间隔。
2. 异步模式下对照远端发送要求、本端接收能力及远端检测倍数，核查超时前是否确实连续缺包。
3. 若对端仍按期发出，检查队列丢弃和本地处理延迟，随后对齐路由切换记录。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "bfd" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e udp.srcport -e udp.dstport -e bfd.sta`

## 正常反例与复测

发送间隔允许一定变化，协商参数也可能更新。一次晚到或镜像点缺帧无法独立证明链路中断。复测应覆盖同等负载，检查会话稳定性并区分检测恢复时间和业务收敛时间。

参考 [RFC 5880](https://www.rfc-editor.org/rfc/rfc5880.html)。
