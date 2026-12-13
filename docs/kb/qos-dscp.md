---
title: 语音跨区后变差，追踪 DSCP 标记变化
rule_ids: []
protocols: [IP, UDP, RTP]
kind: topic
aliases: [DSCP改写, QoS不生效, 语音优先级, 服务质量标记]
symptoms: 接入侧语音流畅，进入广域网或隧道后与大流量相互影响
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在业务终端出口、策略边界前后及远端入口采集同一方向的媒体报文，并取得设备分类与队列统计。记录内层业务地址及隧道端点。示例针对 IPv4，使用其他地址族时需核对对应的流量类别字段。

## 排查步骤

1. 选取同一批媒体序号或可配对的数据报，逐段比较差分服务标记。
2. 若标记改变，先核对边界是否按设计重新分类。
3. 若标记一致，继续确认实际进入的队列、调度策略和高负载时的丢弃。
4. 不要把整个服务字段的变化都归于优先级。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "ip" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e ip.dsfield.dscp -e ip.dsfield.ecn -e udp.dstport`

## 正常反例与复测

隧道内外标记可能按不同策略处理，跨管理域重新标记也可能正常。标签本身不能保证时延。复测应选择业务负载相近的时段，结合队列等待和接收端抖动判断优先级是否达到预期。

参考 [RFC 2474](https://www.rfc-editor.org/rfc/rfc2474.html)。
