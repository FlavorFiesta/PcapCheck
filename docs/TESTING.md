# 测试说明

## 常规测试

```powershell
backend/.venv/Scripts/python.exe -m pytest backend/tests -q -ra
backend/.venv/Scripts/python.exe tools/review_checks.py
backend/.venv/Scripts/python.exe tools/verify_kb.py
```

常规测试包含纯单元测试和使用自行合成报文的 TShark 集成测试。未安装 TShark 时，标记为 `tshark` 的测试会明确跳过。

GitHub Actions 运行不依赖 TShark 的单元测试、既有回归检查、知识库校验、源码公开检查、npm 审计、网页端构建及页面冒烟测试；它不代表已经验证真实抓包或 Windows 安装覆盖。

```powershell
backend/.venv/Scripts/python.exe -m pytest backend/tests -m "not tshark and not external_capture" -q
```

测试使用临时数据库和配置，避免读取或覆盖真实 API 密钥与抓包记录。

`backend/tests/test_desktop_workflow.py` 还会构建并隐藏原生 Tk 窗口，使用固定模拟接口检查证据跳转、知识库搜索、进度恢复与设置滚动容器，不调用真实 AI 或启动抓包。运行这些组件测试需要 Tk 和桌面会话；它们不能代替 1366×768、125%/150% 缩放及真实驱动的人工验收。

批量导入测试位于 `backend/tests/test_batch_import.py`：包含串行调度、暂停/恢复、无效文件、未知响应恢复、旧后端保护、数据库幂等并发提交和重试保护。标记 `tshark` 的测试会实际解析自行生成的报文，先导入损坏样本，再修复样本并验证同 ID 重试；不会读取客户抓包或调用云端。

队列恢复回归还覆盖“后台已完成、轮询响应丢失、原文件已移走”的组合：仅复查已知任务，不重复提交；确认就绪后继续后续队列。

`test_flow_control_rule.py` 验证 R07 对零窗口与窗口占满的区分、同流同方向阈值、乱序时间戳，以及窗口占满不能抬高零窗口数量或延长其观察跨度。还覆盖解析器的缺失时间标记、非法/非有限时间、跨度溢出和有效epoch 0：未知时间不能触发时间阈值或输出虚构跨度。确诊的是重复零窗口通告现象，不是应用故障根因。

质量概览测试在 `backend/tests/test_capture_quality.py`：覆盖时间乱序与零时间戳、缺失/非法长度、历史报告缺失值、AI 抽样与全抓包统计分离、报告快照、两种导出及真实 TShark 合成截断抓包。桌面组件测试和网页 smoke 同时验证实测零值、历史降级以及文件名不能作为健康依据。测试不读取真实抓包或访问 AI。

报告对比新增 `test_report_comparison.py`，覆盖多 finding 保留、方向交换、AI/未知方式并列、坏 JSON/规则 ID 拒绝、白名单数值与比例口径、旧元数据降级，以及实际 ASGI 路由的导出摘要冲突和跨站请求拒绝。`test_comparison_context.py` 覆盖旧库非破坏迁移、导入与实时缓冲解析器版本快照、失败重试、指纹固定/完整性和打包元数据加载。

跨应用升级的导入测试保留两份不同的历史导入指纹，再在同一当前规则版本下生成比较，验证不会误算数值差；缺少历史导入指纹也必须降级，不能套用当前代码指纹。

脱敏诊断包测试在 `test_diagnostic_bundle.py`，只使用隔离设置/日志和合成秘密值；检查 ZIP 内容白名单、日志截断/非法格式/路径边界、默认不读日志、预览冻结、缓存容量/过期与摘要拒绝。桌面真实组件及网页 smoke 覆盖默认选项、旧响应忽略、切换清空、保存取消等交互。功能测试不等同于视觉、高 DPI 或真实驱动权限验收。

Windows 诊断依赖测试还覆盖 UNC、映射盘、逐级重解析点、自动 PATH 候选及 Npcap 的 WINDIR 候选：路径与命名空间均使用合成桩，不访问真实网络共享。保存回归覆盖 HTTP 409/410、普通错误保留 token/digest 重试、下载中切换/离页不落盘或创建 Blob，以及磁盘写入、刷新、替换失败时保留旧文件。

## 外部抓包回归

报告可读性回归在 `test_report_presentation.py`：检查中文单位、百分比、缺失与实测0区分、未知字段保留、详情/列表/导出一致性、HTML转义和原数据库快照不变，并以真实规则的合成输入验证DNS慢响应样本、高位带宽区间和IPv6源—目标组合口径。`test_report_readability_ui.py` 使用真实Tk组件验证详情展开、键盘操作、证据入口及360/800宽度换行；网页smoke验证契约兼容与导航。组件测试不能替代实际高DPI环境。2026-10-31完整回归314项通过，网页1280/937宽度浏览器检查通过。

部分历史回归测试依赖 Wireshark 官方测试样本（`tests/captures/`）。公开源码不再分发这些文件。自行从 [Wireshark 官方源码的 test/captures](https://gitlab.com/wireshark/wireshark/-/tree/master/test/captures) 获取有权使用的样本，核实每份素材许可，然后执行：

```powershell
backend/.venv/Scripts/python.exe -m pytest backend/tests --external-captures -q -ra
```

未显式加参数时，`external_capture` 测试跳过；显式开启后缺少样本会失败，不将缺失样本当作成功。

## 合成数据

`backend/tests/pcapcraft.py` 是自行生成协议报文的工具，测试按需写入临时目录。生成可手动导入的演示抓包：

```powershell
New-Item -ItemType Directory -Force tests | Out-Null
backend/.venv/Scripts/python.exe tools/gen_synthetic.py
```

输出在 `tests/captures_synthetic/`，这些生成文件已被 Git 忽略。请勿使用真实客户抓包作为公开测试附件。
