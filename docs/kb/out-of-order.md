---
title: TCP 乱序比例异常
rule_ids: [S08_OUT_OF_ORDER]
protocols: [TCP]
symptoms: 长连接吞吐不稳、偶发卡顿、大流量传输性能低于链路标称
severity: 中(疑似)
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

IP 网络不保证按序到达。报文经不等价路径(ECMP/多链路哈希不同)、设备 QoS 重排序、或丢包后重传补位,都会造成接收端乱序。少量乱序无碍;比例偏高会触发接收端大量重复 ACK 与不必要重传,吞吐量显著下降。

## 判断标准

S08 按全抓包 TCP 帧计算。乱序至少 5 帧且占比至少 10%，或至少 2 帧且占比至少 20% 时命中。小样本中 10 帧有 2 帧乱序即可触发，需要结合流量规模复核。

## 报文证据特征

- `tcp.analysis.out_of_order` 是 Wireshark 根据同方向下一预期序号等条件给出的疑似乱序标记；当前段的序号小于下一预期序号，且需结合重传时序判断。
- 伴随 `tcp.analysis.duplicate_ack` 增多；若出现 `tcp.analysis.lost_segment`，还需排除抓包起点、镜像丢包和单向采集，不可直接确认为真实链路丢包。

来源：[Wireshark TCP Analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)。
- 只有一个方向出现乱序时，先核对该方向的采集点和路径变化，不能据此推断回程走不同链路。

## 排查步骤

1. 统计乱序分布:`tshark -r "capture.pcap" -Y "tcp.analysis.out_of_order" -T fields -e frame.number -e ip.src -e ip.dst -e tcp.stream`
2. 查看会话流量 `tshark -r "capture.pcap" -q -z conv,tcp`，结合上一步的流号核对受影响的会话。
3. 用 PowerShell 统计序号缺口标记 `tshark -r "capture.pcap" -Y "tcp.analysis.lost_segment" -T fields -e frame.number | Measure-Object`。结合两端报文确认是否真实丢包。
4. 核对路径:是否 ECMP/聚合链路哈希、QoS 重排序、无线与有线混跑;在路径两端同时抓包比对到达顺序。

## 处置建议

等价路由场景考虑按流哈希(基于五元组)保证单流同路径;排查链路切换/震荡日志;QoS 设备调整重排序策略。纯乱序可先观察,伴随丢包优先处理链路质量;持续恶化再复核 R01/P14。
