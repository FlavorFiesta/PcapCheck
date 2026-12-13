---
title: TCP 重传风暴
rule_ids: [R01_RETRANS_STORM]
protocols: [TCP]
aliases: [丢包, 重传, 重复ACK, TCP重传, retransmission]
symptoms: 上网卡顿、传输反复停顿、应用超时、下载速度骤降
severity: 高(确诊)
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

发送端可能因重复 ACK 或等待确认超时重发数据。抓包中的重传标记也受采集位置、镜像重复和乱序影响，需结合 ACK 进展和两端记录核实。

## 判断标准

R01 汇总全抓包 TCP 帧。重传至少 10 帧，或至少 5 帧且占比至少 15% 时命中。即使 1,000 帧中只有 10 帧重传也能触发。该规则没有限定时间窗口，可与 P14 同时命中，不能单独证明持续丢包。

## 报文证据特征

- 用 `tcp.analysis.retransmission` 定位候选帧，核对相邻 ACK 与时间间隔。参阅 [Wireshark TCP 分析](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html)。
- 比较同方向报文的序号范围，检查数据是否重叠。分段变化时长度可能不同。
- 常见伴随 `tcp.analysis.lost_segment`(接收端视角的序号缺口)与大量 `tcp.analysis.duplicate_ack`。

## 排查步骤

1. 列出重传帧及五元组:`tshark -r <文件>.pcap -Y "tcp.analysis.retransmission" -T fields -e frame.number -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e tcp.seq`
2. 确认集中在哪几条流:`tshark -r <文件>.pcap -q -z conv,tcp` 对比重传流与总流量。
3. 按秒看重传时间分布:`tshark -r <文件>.pcap -q -z io,stat,1,"COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission"`
4. 判断丢包位置:单一流集中→查该会话两端与路径设备;多流同时爆发→查公共链路(交换机端口 error 计数、无线 RF、带宽占用)。

## 处置建议

先分清「链路丢包」与「对端处理能力不足」(后者常伴随零窗口)。物理链路:检查光衰/网线/端口错包计数;无线:看信号强度与重传率;中间设备:核查防火墙、代理的会话与限流策略。若重传集中在单一会话,重点抓取两端及中间路径复测。
