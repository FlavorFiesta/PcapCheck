---
title: UDP 空闲后第一条消息收不到
rule_ids: []
protocols: [UDP, NAT]
kind: topic
aliases: [UDP映射超时, NAT老化, 空闲后断流, UDP保活]
symptoms: 会话持续发送时正常，静默后对端主动推送无响应
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端、地址转换设备两侧和应用对端记录空闲前后的数据报，并查看对应映射的创建、刷新与释放时间。对照业务心跳和系统休眠记录，确认空闲期间是否真的没有其他数据刷新同一映射。

## 排查步骤

1. 先找到最后一次双向成功交付，再查看静默后的首包由哪一侧发出。
2. 若对端仍向旧端口发送，核对映射是否已过期及内侧下一次发送是否产生了新端口。
3. 若映射仍在，继续检查来源过滤、终端睡眠和应用接收状态。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "udp" -T fields -e frame.number -e frame.time_relative -e ip.src -e udp.srcport -e ip.dst -e udp.dstport -e udp.length`

## 正常反例与复测

端口重新分配不一定导致故障，双方若已更新目标仍可通信。不同设备的刷新条件与超时值可能不同，不宜套用固定秒数。复测使用原有业务的不同空闲间隔，记录首包交付和恢复时间。

参考 [RFC 4787](https://www.rfc-editor.org/rfc/rfc4787.html)。
