---
title: 镜像口收到两份相同报文，排除重复采集
rule_ids: [R01_RETRANS_STORM]
protocols: [TCP, Ethernet]
kind: topic
aliases: [镜像重复, 重复包, 抓包重复, 重传误报]
symptoms: 同一批报文几乎总是成对出现，重传数量突然升高
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在汇聚镜像口保留原始文件，并取一个独立的单接口采集点作为参照。请管理员核对镜像是否同时包含入端口、出端口、聚合成员或虚拟交换机上下层。记录是否合并过不同来源的文件。

## 排查步骤

1. 在同一连接方向内比较序号范围、长度和相邻时间差，再核对链路层地址、接口编号及标识字段。
2. 若几乎所有数据和确认都成对出现，而独立采集点只见一份，优先核查镜像拓扑。
3. 若仅部分区间重复，继续检查确认推进与实际发送记录。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp.len > 0" -T fields -e frame.number -e frame.time_relative -e frame.interface_id -e eth.src -e eth.dst -e ip.id -e tcp.seq_raw -e tcp.len`

## 正常反例与复测

相同序号也可能是真实重发，纯确认包更可能反复使用同一序号。不要在原始证据上按序号直接去重。复测时分别统计两个采集点的重复特征，确认应用时延是否与异常同步。

参考 [Wireshark TCP 分析](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)。
