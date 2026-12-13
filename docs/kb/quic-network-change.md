---
title: 切换网络后会议或下载暂停，核对 QUIC 路径变化
rule_ids: []
protocols: [QUIC, UDP]
kind: topic
aliases: [QUIC迁移, 切网断流, 网络切换卡顿, 连接迁移]
symptoms: 无线切到移动网络后业务短暂停顿，地址变化后重新连接
severity: 人工核查
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 抓包位置

在终端同时记录切换前后的网络接口，保留应用连接事件、接口地址变化和服务端对应会话日志。确认应用确实采用此传输协议，并标注旧接口最后可用时间、新接口获得路由时间及用户操作时间。

## 排查步骤

1. 按端点记录区分原连接换路径和重新建立连接。
2. 对照前后地址端口、可见连接标识以及端点记录的路径验证结果。
3. 若新接口已就绪但业务没有恢复，核对服务端是否收到新路径流量。
4. 若新接口尚无可用地址，先查接入阶段。

## 离线核对

在 PowerShell 中将文件名替换为本地抓包路径。首列为帧号，可回到报文浏览核对上下文。

`tshark -n -r "capture.pcapng" -Y "quic" -T fields -e frame.number -e frame.time_relative -e ip.src -e ipv6.src -e udp.srcport -e quic.dcid -e quic.scid`

## 正常反例与复测

连接标识允许变化，五元组改变也可能只是地址转换重新分配。加密报文通常不能直接展示路径验证详情。复测相同切换路线，分别记录网络准备时间、传输恢复时间和业务恢复时间。

参考 [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)。
