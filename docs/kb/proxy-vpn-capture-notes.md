---
title: 代理 / VPN 场景抓包要点专题
rule_ids: [S09_MTU_BLACKHOLE, S11_HANDSHAKE_RTT]
protocols: [TCP, TLS, UDP, ICMP, GRE]
kind: topic
aliases: [代理不通, VPN不通, VPN连不上]
symptoms: VPN 内部分系统打不开、走代理后抓不到真实地址、大文件传输停滞、建连慢
severity: 中
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

分别记录业务接口、隧道外部和代理两侧的流量。封装会影响可见的地址和实际可用尺寸。代理可能独立建立上游连接，名称解析也可能由代理完成。记录应用实际选择的代理地址和接口，避免把不同层次的连接看成一条流。

## 排查步骤

1. 用原始时间戳和共同事件估计时钟偏差，代理两段按业务标识对应。只在隧道外部采集时，不能直接根据外层地址确认内部业务目标。
2. 大包重传时展开相关分片反馈，比较封装前后的长度和后续确认。查明应用实际经过的路径，不要只测到隧道网关为止。
3. 分段核对握手 `tshark -n -r client.pcap -Y "tcp.flags.syn==1" -T fields -e frame.number -e frame.time_relative -e tcp.stream -e tcp.analysis.ack_rtt`。
4. 向管理员核对内部解析视图与代理实际采用的解析器，保留不同位置的响应记录。

## 正常反例与复测

隧道内探测成功只说明该次探测通过，业务连接还需检查路由和服务响应。经过中间设备时跳数可能变化，不能据此认定存在代理。对照服务端访问日志与客户端最终选择的传输方式，复测时分别记录代理等待和首个成功响应时间。

参考 [RFC 4301](https://www.rfc-editor.org/rfc/rfc4301.html)。
