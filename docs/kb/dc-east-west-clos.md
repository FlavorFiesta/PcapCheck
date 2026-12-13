---
title: 数据中心东西向流量排查(CLOS 架构)专题
rule_ids: [S08_OUT_OF_ORDER, P13_BANDWIDTH_SATURATION]
protocols: [TCP, UDP, ICMP, ARP, BGP]
kind: topic
symptoms: 跨机架互访慢、微服务调用抖动、迁移后性能下降、部分路径不通
severity: 中
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在源主机、目标主机及实际承载这组流量的叶交换机上联取证。记录所属租户、地址转换、虚拟交换机位置和采集方向。南北向访问成功不能证明东西向路径正常。先用共同事件核对时钟偏差及镜像完整性。

## 排查步骤

1. 按业务端点和时段选取一组快慢连接，对照实际等价下一跳与链路成员。若有路径切换，记录切换前后的转发表和受影响的业务范围。
2. 查看疑似乱序与重传 `tshark -n -r src.pcap -Y "tcp.analysis.out_of_order || tcp.analysis.retransmission" -T fields -e frame.number -e frame.time_relative -e tcp.stream`。
3. 用 `tshark -n -r src.pcap -q -z conv,tcp` 比较各连接流量，并按出口对照队列等待和丢弃增量。
4. 查看路径反馈 `tshark -n -r src.pcap -Y "icmp.type==11 || icmp.type==3"` 并核对错误所引用的业务报文。

## 正常反例与复测

少量大流集中本身不能证明拥塞，单点乱序也可能来自镜像汇聚。个别节点不回应路径探测时，应先核对实际转发和错误响应限制。若双端缺帧，先排除卸载和采集丢弃，再定位最早的差异点。复测时记录各成员的业务完成时间及队列统计，保留快慢连接的原始帧号。

参考 [RFC 2992](https://www.rfc-editor.org/rfc/rfc2992.html)。
