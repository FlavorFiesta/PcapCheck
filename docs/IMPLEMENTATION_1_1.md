# 1.1.0 第一阶段实施计划

> 执行方式：当前会话逐项实施，先失败测试、再实现、再回归；每项在 VERSION_PLAN.md 同步状态。

**Goal:** 补齐已批准的证据查看、知识库阅读、依赖检查和基础操作层级。
**Architecture:** 复用已有 REST 接口，在 desktop_gui/inspection.py 中隔离详情面板、异步读取和文本呈现；main.py 仅集成入口与布局。依赖状态增加只读接口，保持现有路由兼容。
**Tech Stack:** Python 3.12、Tkinter、FastAPI、pytest；不增加依赖。
**Spec:** VERSION_PLAN.md 的 1.1.0 阶段。

## 全局约束

不读取真实密钥或上传数据；本地规则不依赖 AI；后台错误在所属详情区显示；请求代次失效后丢弃响应；不迁移数据库。不修改已发布的 1.0.9 安装包。

## Task 1：可测试的详情模型与证据查看

Files: desktop_gui/inspection.py（新），desktop_gui/main.py，backend/tests/test_desktop_workflow.py（新）。
Interfaces: `frame_filter(no: int) -> str`; `tree_lines(nodes: list) -> list[str]`; `LatestRequest.load(path, on_result, on_error)`；`DetailPane.open_frame(capture: dict, no: int)`。

- [x] 测试 `frame_filter(12) == 'frame.number == 12'`、非法帧号拒绝、树嵌套展开、乱序响应与关闭失效。
- [x] 运行 pytest，观察未实现接口导致的失败。
- [x] 详情面板调用 `/api/captures/{id}/frames/{no}/detail`；明确所属文件、重试与复制过滤条件。转义路径段，避免把显示名当 ID。
- [x] 报告证据绑定捕获 ID 快照，不在点击时读取可能已变更的 self.capture。
- [x] 回归与真实 Tk 组件构造/事件测试通过；视觉检查另列发布门禁。

## Task 2：知识库搜索与正文

Files: desktop_gui/inspection.py，desktop_gui/main.py，backend/tests/test_desktop_workflow.py。
Interfaces: `filter_articles(articles, query, protocol) -> list[dict]`; `KnowledgePane.open_article(article_id: str)`。

- [x] 测试大小写不敏感搜索、协议过滤、无匹配和空列表，保留 ID。
- [x] 测试“先请求 A 再请求 B，A 最后返回”只能展示 B。
- [x] 页面使用 `/api/kb/articles` 列表和 `/api/kb/articles/{id}` 正文；保留原文、滚动和复制，不执行内容。
- [x] 替换统计页的主内容；报告文章绑定真实 ID；刷新失败保留可恢复状态。
- [x] 回归与隔离组件测试通过。

## Task 3：依赖检查

Files: backend/app/api/settings_api.py，desktop_gui/inspection.py，desktop_gui/main.py，backend/tests/test_desktop_workflow.py。
Interface: GET `/api/diagnostics/dependencies` 返回 backend/tshark/npcap/capture 四项状态及面向用户的说明，禁止返回 API Key。

- [x] 测试无 TShark、无可用接口、正常接口和枚举异常；不得启动抓包。
- [x] Windows Npcap 文件检测与接口枚举分开；非 Windows 返回不适用。TShark 执行失败不标为就绪；外部来源不误计为 Windows 本地网卡。
- [x] 首次启动异步检查，提供重试/打开设置；检测失败不禁止读历史与知识库。
- [x] 保存设置后重新检测；接口使用现有来源防护。
- [x] 回归通过。

## Task 4：主页、报告与基础适配

Files: desktop_gui/main.py，backend/tests/test_desktop_workflow.py。

- [x] 测试空/已有捕获状态文案、窗口尺寸上限、证据所属文件和忙碌状态恢复。
- [x] 已有捕获时压缩导入框；主次按钮重命名；云端边界始终明确；报告首屏显示文件名。
- [x] 不定进度替代固定 8%；设置表单滚动与说明可见；主按钮颜色改善。
- [x] 完整 pytest 91 通过/25 外部样本跳过；Python 编译、11 项既有回归、知识库校验、前端构建/冒烟通过。
- [ ] 隔离桌面截图及真实高 DPI 验收：截图工具应用授权超时，未取得截图；尚未验证真实 AI/Npcap。

## 交付

- [x] 更新 VERSION_PLAN.md 已完成项及验证记录。
- [x] 公开源码允许清单加入这两份计划，README 添加计划链接。
- [x] 已将 11 个已验证源码/文档文件同步回实际项目并逐个校验哈希；原源码备份至本地 `_backups/ux-phase1-20261024`，未触碰 data、安装包与 GitHub。

公开源码导出检查：172 个允许清单文件（含清单共 173 个候选）通过检查；未发现被禁止的抓包、数据库、二进制或已知密钥模式。源码扫描不能替代人工审计。
