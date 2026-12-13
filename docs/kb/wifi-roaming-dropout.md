---
title: 无线漫游掉线专题
rule_ids: []
protocols: [802.11, EAPOL, ARP, DHCP, ICMP]
kind: topic
aliases: [Wi-Fi, 无线掉线, WiFi断网, 无线断网, 无线漫游, 无线不稳定]
symptoms: 移动中断网几秒、漫游后视频会议卡断、终端乒乓重连、跨 AP 切换丢包
severity: 高
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

终端切换接入点时，扫描、重新关联、认证和数据路径恢复的顺序及耗时可能不同。以旧路径最后一次业务成功和新路径第一次成功之间的时间评估用户可见中断。只在终端空闲时观察到流量间隔，不能据此断定掉线。

## 判断标准(报文特征)

- 空口抓包需监听模式网卡并锁定信道。Deauth:`wlan.fc.type_subtype==0x0c`;Disassoc:`wlan.fc.type_subtype==0x0a`;漫游标志:Reassociation Request `wlan.fc.type_subtype==0x02`。
- 对齐终端与控制器日志。核对连续切换的接入点标识、驻留时间和用户位置，区分正常移动、帧重试和反复切换。
- 对比同一接收位置的信号变化与 `wlan.fc.retry==1` 的时间分布，避免按固定信号值判断漫游是否正常。

## 报文证据特征

- 分别记录关联成功时间、认证完成时间和首个有效业务应答。跨信道时需覆盖新旧两侧，不能仅凭某个握手帧推算总中断。
- DHCP 重新申请可能与终端策略或网段变化有关，不能据此判定网关主动断开终端。

## 排查步骤

1. 管理帧时间线:`tshark -r <文件>.pcap -Y "wlan.fc.type_subtype==0x0c || wlan.fc.type_subtype==0x0a || wlan.fc.type_subtype==0x02" -T fields -e frame.number -e frame.time_relative -e wlan.sa -e wlan.bssid -e wlan.fc.type_subtype`
2. 信号与重传:`tshark -r <文件>.pcap -Y "wlan_radio.signal_dbm" -T fields -e frame.number -e wlan.sa -e wlan_radio.signal_dbm -e wlan_radio.data_rate`
3. 有线侧核对断网窗口:在接入交换机镜像口抓 `arp || icmp`,与空口漫游时间对齐。

## 处置建议

按延迟发生的阶段核对覆盖、接入授权或新路径转发。对照同一路线的正常记录，确认用户实际中断时长。参考 [Wireshark 无线采集说明](https://wiki.wireshark.org/CaptureSetup/WLAN)。
