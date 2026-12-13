# 报文检查 · PcapCheck

面向 Windows 的本地抓包分析工具。导入报文，查看协议与会话，运行诊断规则并生成中文报告。

**1.2.1** · Windows · Python 3.12 · React / TypeScript · MIT

[下载中文安装版](https://github.com/FlavorFiesta/PcapCheck/releases/download/v1.2.1/PcapCheck_Setup_1.2.1.exe) · [下载免安装版](https://github.com/FlavorFiesta/PcapCheck/releases/download/v1.2.1/PcapCheck_Portable_1.2.1.zip) · [发布说明与校验文件](https://github.com/FlavorFiesta/PcapCheck/releases/tag/v1.2.1)

[更新日志](CHANGELOG.md) · [知识库覆盖与已知问题](docs/KB_REVIEW.md) · [版本计划](docs/VERSION_PLAN.md) · [开发与构建](docs/GETTING_STARTED.md)

## 从导入到查看证据

Windows 安装版和便携版使用原生桌面界面。安装带 TShark 的 Wireshark 后启动程序，便携版请先完整解压，再运行 `PcapCheck.exe`。

1. **导入抓包**。将文件拖到「一键分析」或从「导入队列」多选文件。队列逐个解析，已就绪的文件可以先看。
2. **浏览报文**。选中已就绪任务，点击右上角绿色的「打开报文」，也可双击任务。在「一键分析」中，可直接点「当前抓包」旁的「浏览报文」。
3. **生成报告**。在「一键分析」中选择抓包，点击「开始本地诊断」。导入和浏览都不会自动运行诊断。
4. **核对证据**。点击摘要中的问题数量跳到对应分组。点击帧号查看解码，再点「在报文中定位」会清除筛选并跳到该帧。点击「一键分析」返回报告。

## 近期更新

| 版本 | 主要变化 |
| --- | --- |
| 1.2.1 | 诊断报告默认收起关联知识文章，点击篇数展开。报文浏览加宽滚动条，拖动位置更容易辨认。 |
| 1.2.0 | 本地诊断扩充到 50 条规则，知识库增至 124 篇。可按症状、正文和规则短号查找，旧索引缺少字段时提示重新导入。 |
| 1.1.3 | 报告按级别跳转，处置建议前置，证据帧可展开和跨页定位。「报文列表」改名为「文件管理」。 |
| 1.1.2 | 移除侧栏重复图标。「一键分析」可直接浏览当前文件，返回同一文件保留筛选和位置。 |
| 1.1.1 | 解析完成后突出显示绿色打开按钮和帧数。桌面新增报文浏览、协议树、筛选和流追踪。 |
| 1.1.0 | 加入批量导入与重试、抓包质量概览、报告对比和脱敏诊断包，修正 ARP 与 TCP 流控误判。 |

从 1.0.5 到 1.2.1 的功能、修复和升级注意事项见[完整更新日志](CHANGELOG.md)。历史安装包和校验文件见 [GitHub Releases](https://github.com/FlavorFiesta/PcapCheck/releases)。

## 能做什么

- 拖放或点击导入 PCAP、PCAPNG、CAP，以及 `.pcap.gz`、`.pcapng.gz`。
- 通过 TShark 解码报文，查看字段树、TCP/UDP 会话和协议统计。
- 运行本地诊断，从报告打开证据帧和关联知识文章。
- 识别重传、RST、DNS/DHCP 异常、TCP/DNS/DHCP 无响应、IPv6 邻居发现与路径 MTU、抓包截断，以及部分 SMB/SIP/HTTP/2 错误。
- 查看抓包质量、对比历史报告、导出 HTML 或 Markdown 报告，支持实时抓包。
- 可选配置兼容 OpenAI Chat Completions 接口的 AI 服务，支持辅助说明与 AI 直达分析。

本地规则诊断不需要 AI 服务。AI 功能默认关闭。启用后会将报文摘要发送给你配置的服务，脱敏开关也请在使用前确认。服务地址、密钥及报告等保存在本机，不随源码提供。

## 知识库能覆盖哪些问题

**1.2.1 包含 50 条本地诊断规则和 124 篇知识文章**，包括 50 篇规则说明和 74 篇人工排查专题。AI 直达分析跳过本地规则和知识库。

本轮[新增 24 条规则](docs/KB_REVIEW.md)，可从诊断报告打开证据帧和处置建议。例如网页访问失败时可区分 DNS 拒绝、HTTP 403 和限流，会议卡顿时可分别核对无线重试、RTP 序号缺口和 RTCP 接收报告。新增结果分为 13 项疑似问题和 11 项潜在风险，需要结合业务复核。

**从 1.1.3 或更早版本升级时，建议重新导入旧抓包，再运行「开始本地诊断」。** 旧索引可能缺少新字段，重新诊断时报告会提示。原有历史报告保持不变。

| 遇到的问题 | 从这里开始 |
| --- | --- |
| 拿不到 IP 或换工位后断网 | [DHCP 中继与地址池](docs/kb/dhcp-relay.md) · [接入 VLAN](docs/kb/access-vlan.md) · [网关 ARP](docs/kb/gateway-arp.md) |
| 网页打不开或很慢 | [分域解析](docs/kb/dns-split-view.md) · [双栈回退](docs/kb/dual-stack-fallback.md) · [首字节与下载耗时](docs/kb/http-response-delay.md) |
| 认证通过却无法访问 | [域控定位](docs/kb/ad-dc-discovery.md) · [代理认证 407](docs/kb/proxy-auth-407.md) · [网页 401 和 403](docs/kb/http-access-denied.md) |
| 移动时断网或会议卡顿 | [漫游后恢复](docs/kb/wifi-after-roam.md) · [RTP 序号缺口](docs/kb/rtp-sequence.md) · [视频定格](docs/kb/video-freeze.md) |
| 跨机架慢或部分连接失败 | [双端时间对齐](docs/kb/capture-time-align.md) · [等价路径](docs/kb/ecmp-flow-path.md) · [微突发](docs/kb/dc-microburst.md) |
| 虚机迁移后访问异常 | [VNI 与 VLAN](docs/kb/vxlan-vni-map.md) · [EVPN 迁移](docs/kb/evpn-mobility.md) · [租户路由导入](docs/kb/vrf-import.md) |

在「知识库」输入症状、正文关键词或规则短号（如 `S18`）。按短号搜索时先看规则说明，再看相关专题。报告中点「展开知识库（N 篇）」后，点击中文标题阅读文章。再次点击「收起知识库」即可隐藏文章列表。

[规则与专题索引、验证结果](docs/KB_REVIEW.md) · 124 篇均为 AI 起草、待人工审核。尚无真实工单覆盖率统计。1.2.1 安装包和便携版包含本轮全部更新，原 1.1.3 包保留 26 条规则和 35 篇文章。

## 从源码启动

准备 Windows 10/11、Python 3.12（包含 Tk）和 [Wireshark / TShark](https://www.wireshark.org/download.html)。实时抓包另需自行安装 [Npcap](https://npcap.com/)。源码中不附带这两个程序。

在项目根目录的 PowerShell 执行：

```powershell
python -m venv backend/.venv
backend/.venv/Scripts/python.exe -m pip install -r backend/requirements.txt
./start_desktop.bat
```

首次启动后，在设置页确认 TShark 路径，然后将抓包文件拖入主页。无需填写 AI 密钥也能运行本地诊断。

网页端开发、测试和打包命令见 [开发指南](docs/GETTING_STARTED.md)、[测试说明](docs/TESTING.md) 和 [发布说明](docs/RELEASING.md)。

## 项目结构

```text
backend/app/       FastAPI、报文解析、规则与数据访问
backend/tests/     单元测试和集成测试
desktop_gui/      Tkinter 原生桌面界面
frontend/         React / TypeScript 网页界面
docs/kb/          中文诊断知识文章
packaging/        Windows 打包脚本与中文安装器配置
tools/            知识库验证、合成样本和源码公开检查
```

## 诊断边界

规则结果用于排查线索，需结合抓包位置、双向流量与设备日志确认。没有命中规则不表示网络一定正常。加密正文、单向抓包和抓包结束处的无响应均可能影响结论。**HTML 和 Markdown 报告导出保留原文**，AI 脱敏设置只影响发送给模型的内容。分享前请检查文件名、地址和报告正文。

本应用是本机工具，没有面向公网部署的用户认证体系。启动脚本默认只监听 `127.0.0.1`。

## 参与和许可

欢迎提交 Issue 和 Pull Request，提交前请阅读 [贡献指南](CONTRIBUTING.md)。安全问题请参见 [安全说明](SECURITY.md)，勿在公开 Issue 中附带真实密钥或客户抓包。

项目自身代码与文档按 [MIT](LICENSE) 许可发布，第三方内容保留各自许可，详见 [第三方组件说明](THIRD_PARTY_NOTICES.md)。[GitHub 仓库](https://github.com/FlavorFiesta/PcapCheck) · [发布说明](docs/RELEASING.md)。
