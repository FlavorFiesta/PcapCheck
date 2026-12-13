---
title: 两端抓包时间对不上，先校准事件顺序
rule_ids: [U50_TIME_REVERSAL]
protocols: [TCP, UDP]
kind: topic
aliases: [时间对齐, 多点抓包, 双端抓包, 时间戳偏差, 负延迟]
symptoms: 客户端记录的发送时间晚于服务端收到时间，怀疑链路时延异常
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在客户端、服务端以及必要的中间转发点保留同一时窗的双向记录。注明每个文件的采集接口、时钟来源、时间精度与采集方向。先将显示统一到同一时区，保留原始时间戳，所有偏差计算在副本中完成。

## 排查步骤

1. 选取多组两端均可识别的事件，结合方向、原始序号和载荷长度配对。
2. 分别检查开始和结束时的时间差是否稳定。
3. 若差值持续漂移，缩小对照窗口并查时钟同步日志。
4. 经过终止连接的代理时，改用业务请求标识连接两段记录。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "tcp" -T fields -e frame.number -e frame.time_relative -e frame.time_epoch -e ip.src -e tcp.srcport -e tcp.seq_raw -e tcp.ack_raw -e tcp.len`

## 正常反例与复测

两个采集点之间还存在真实传输时间，单个报文的时间差不能直接当作时钟偏移。无法限定误差时，只比较各点自身测得的往返或处理间隔。复测保留配对帧号和误差范围。

参考 [RFC 7679](https://www.rfc-editor.org/rfc/rfc7679.html)。
