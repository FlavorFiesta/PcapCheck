---
title: 平均带宽不高却周期性卡顿，检查微突发
rule_ids: [P13_BANDWIDTH_SATURATION]
protocols: [TCP, UDP]
kind: topic
aliases: [微突发, 队列丢包, 突发拥塞, incast]
symptoms: 多台服务器同时回传时延迟突然上升，分钟级利用率不高
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在多条输入流汇聚前与共享出口同时观察，并取得设备可用的高频队列深度、出方向丢弃和限速统计。记录端口速率、计数器采样间隔及镜像口本身的承载能力，确认采集端没有先出现瓶颈。

## 排查步骤

1. 按实际业务周期从秒级逐步缩小统计窗口，比较多个发送者是否同时向同一出口集中。
2. 把流量峰值与出口排队、接收端到达间隔及应用等待时间配对。
3. 若只有镜像口缺帧而业务端连续，先查镜像口过载和采集丢弃。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp || udp" -T fields -e frame.number -e frame.time_relative -e frame.len -e ip.src -e ip.dst -e tcp.analysis.retransmission`

## 正常反例与复测

短时批量发送不一定导致拥塞，平均利用率较低也不能排除短时排队。单凭抓包字节数无法证明设备队列已经溢出。复测在相似并发量下对照队列峰值、真实丢弃增量与尾部时延。

参考 [RFC 2863](https://www.rfc-editor.org/rfc/rfc2863.html) · [RFC 7011](https://www.rfc-editor.org/rfc/rfc7011.html)。
