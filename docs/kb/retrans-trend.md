---
title: 重传比例偏高趋势
rule_ids: [P14_RETRANS_TREND]
protocols: [TCP]
symptoms: 网络时好时坏、某些时段偶发卡顿、无线区域体验不稳
severity: 低(潜在)
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

P14 检查连续 TCP 帧组成的窗口，和看全抓包的 R01 可以同时命中。单个窗口的最高比例不能证明链路持续恶化。先观察时间分布、受影响的会话及采集质量。

## 判断标准

按抓包顺序每 10 个 TCP 帧组成一个滑动窗口。重传占比超过 5% 就提示，因此一个完整窗口出现 1 个重传标记即可命中。少于 10 帧时不判断。报告记录最高占比窗口的重传帧及整体占比。

## 报文证据特征

- 检查 `tcp.analysis.retransmission` 是孤立出现还是集中发生。窗口按帧计数，实际时间跨度可能不同。
- 查看 `tcp.analysis.rto`，结合 ACK 进展与抓包完整性复核超时原因。
- 若抓包点在无线旁路,可对照 `wlan.fc.retry==1`(802.11 MAC 层重传)区分空口丢包与有线丢包。

## 排查步骤

1. 全览重传占比:`tshark -r <文件>.pcap -Y "tcp.analysis.retransmission" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e tcp.stream`
2. 看时间分布是否成簇:`tshark -r <文件>.pcap -q -z io,stat,1,"COUNT(tcp.analysis.retransmission)tcp.analysis.retransmission"`
3. 对比 RTO 型与快速重传:`tshark -r <文件>.pcap -Y "tcp.analysis.rto" -T fields -e frame.number | more`
4. 换点复测:分别在客户端侧与上联口抓包,定位丢包发生在接入段还是骨干段。

## 处置建议

按簇出现的时间与位置查链路:无线区域查 AP 信号与干扰;有线查光模块/光衰与端口 CRC 计数;拥塞则联动 P13 处理容量。建立基线后定期复测,连续恶化再升级处置。
