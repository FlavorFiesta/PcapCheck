---
title: 隧道在线但换出口后业务中断
rule_ids: []
protocols: [IPsec, ESP, UDP]
kind: topic
aliases: [IPsec不通, NAT-T, 隧道在线业务不通, VPN换网断线]
symptoms: 控制连接仍显示在线，隧道数据计数只在一个方向增长
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在两个隧道端点分别记录外部接口和解封装后的业务接口，保留出口切换前后的事件。对照设备提供的双向安全关联状态、封装与解封装计数和地址转换日志，无需导出任何密钥。

## 排查步骤

1. 先区分协商流量、保活流量和承载业务的数据。
2. 按方向核对外层地址端口变化与设备记录的关联编号。
3. 若一端有封装增量而对端入口未见，核对中间路径和映射。
4. 若对端已收到但未交付内部接口，对照设备丢弃原因与内层路由。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "esp || udp.port == 4500 || udp.port == 500" -T fields -e frame.number -e frame.time_relative -e ip.src -e ip.dst -e udp.srcport -e udp.dstport -e esp.spi -e esp.sequence`

## 正常反例与复测

同一个端口可能同时承载控制和数据，持续出现小包不代表业务可达。重新协商后关联编号变化也可能正常。复测要确认两个方向的数据计数均推进，且原有内部应用完成一次完整请求。

参考 [RFC 3948](https://www.rfc-editor.org/rfc/rfc3948.html) · [RFC 4301](https://www.rfc-editor.org/rfc/rfc4301.html)。
