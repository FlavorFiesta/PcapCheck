---
title: 主机抓到超大段或校验和异常
rule_ids: [U23_CAPTURE_TRUNCATED]
protocols: [TCP, UDP, Ethernet]
kind: topic
aliases: [校验和错误, 网卡卸载, TSO, GRO, 大于MTU]
symptoms: 主机侧发送报文被标校验和错误，抓到的段长度远超接口配置
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

选取同一条业务连接，同时保留主机协议栈附近和网卡外部的双向记录。记录虚拟交换机位置、分段与接收合并配置、网卡统计和抓包截取长度。若只有主机记录，应明确采集发生在哪个处理阶段。

## 排查步骤

1. 先比较原始帧长度与实际保存长度，再区分校验未验证和明确校验失败。
2. 按原始序号覆盖范围对照主机的大段和外部的多段，查看接收确认是否持续推进。
3. 若外部也观察到异常，继续核对实际包长、接口错误和对端处理结果。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp || udp" -T fields -e frame.number -e frame.time_relative -e frame.len -e frame.cap_len -e tcp.len -e tcp.checksum.status -e udp.checksum.status`

## 正常反例与复测

主机可能在网卡填充校验和前记录发送包，接收侧也可能合并多个段。单点现象不能证明线上存在超长帧。复测优先比较独立采集点，无需先改变生产主机的卸载配置。

参考 [Wireshark 网卡卸载](https://wiki.wireshark.org/CaptureSetup/Offloading)。
