---
title: ARP IP 地址冲突
rule_ids: [R05_ARP_CONFLICT]
protocols: [ARP]
symptoms: 时通时断、网关时有时无、部分终端被踢下线、交换机报 IP 冲突日志
severity: 高(确诊)
---

> ⚠️ 状态:AI 起草,未经人工审核——不得直接作为结论依据

## 机理

同一 IPv4 地址由多个 MAC 宣告时，终端的 IP→MAC 邻居映射可能反复变化，造成流量时断时续。这不等同于交换机的 MAC→端口漂移。常见原因有重复静态配置、虚拟机克隆或 ARP 欺骗；也需排除网关高可用切换、代理 ARP 和计划内迁移。

## 判断标准

R05 在同一发送 IP 对应至少两个有效 MAC 时命中。排除发送 IP 为 `0.0.0.0` 的探测，以及格式错误、全零或组播 MAC。规则不依赖 Wireshark 的冲突标记。

## 报文证据特征

- 过滤器 `arp.src.proto_ipv4==<冲突IP> && arp.opcode==2`,可见两个不同源 MAC。
- 免费 ARP(gratuitous):`arp.isgratuitous==1`,请求包内目标 IP 等于发送者 IP。
- 用 `arp.duplicate-address-detected` 检查冲突标记，`arp.duplicate-address-frame` 指向相关帧。未打标记时仍需比对发送地址。

## 排查步骤（PowerShell）

1. 找出冲突 IP 与参与 MAC:`tshark -r "capture.pcap" -Y "arp.duplicate-address-detected || arp.isgratuitous==1" -T fields -e frame.number -e arp.src.proto_ipv4 -e arp.src.hw_mac -e eth.src`
2. 按 IP 与 MAC 组合统计应答次数:`tshark -r "capture.pcap" -Y "arp.opcode==2" -T fields -e arp.src.proto_ipv4 -e arp.src.hw_mac | Group-Object | Sort-Object Count -Descending`
3. 在接入/汇聚交换机查 MAC 地址表找到 MAC 所在端口,顺着跳线定位物理设备。

## 处置建议

比对授权设备清单、地址租约和网关切换时间。确认冲突源后再安排地址调整，避免误停合法网关。复测时检查终端邻居表是否稳定，并确认业务恢复。
