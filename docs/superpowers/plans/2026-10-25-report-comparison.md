# 报告对比 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** 桌面和网页从历史报告选择 A/B，显示保守、可追溯的比较并导出同一快照。

**Architecture:** 后端独立纯比较模块，API 严格读取保存的报告。以结果摘要绑定导出，导出重新计算后摘要不符返回 409。解析器版本与应用管线指纹在导入时记录，当前规则指纹在进程启动时固定；跨版本导入或历史信息缺失时不算数值差。

**Tech Stack:** Python / FastAPI / SQLite / Tk / React / TypeScript。

**Spec:** ../specs/2026-10-25-report-comparison-design.md（用户已确认）

## Global Constraints

- 不重分析、不调用 AI、不修改已有报告或抓包，不正式升级版本或发布。
- 同 rule_id 保留全部 finding；AI/未知方式仅并列查看；未知元数据不算差值。
- 报告记录数不是故障次数；本次未再命中不等于修复。
- 只在隔离源码副本实施；真实项目不是 Git 仓库，用 SOURCE_MANIFEST.json 基线校验与备份同步替代提交。

### Task 1: 导入快照和版本来源

**Files:** backend/app/{__init__,main,db,imports,live,tshark_service,analysis,comparison_context}.py、packaging/build_windows.ps1、tools/export_public_source.py；测试 backend/tests/test_comparison_context.py。

**Interfaces:** comparison_context.report_context(capture) -> dict；tshark_service.decoder_version(executable) -> str | None；captures.decoder_version、captures.import_fingerprint 均可空。

- [x] 写行为测试：旧库迁移保留行；新导入记录版本和管线指纹；重试清空；版本探测失败继续导入；指纹对换行等价、内容变更敏感、缺文件返回未知。
```python
assert context['schema_version'] == 1
assert context['decoder_version'] == capture['decoder_version']
```
- [x] 执行 `python -m pytest backend/tests/test_comparison_context.py -q -p no:cacheprovider`，确认缺失功能失败。
- [x] 单一应用版本仍 1.0.9；PRAGMA table_info 后添加可空列；在实际选定 TShark 后以超时子进程查询认可版本，不传递原输出。固定文件清单包含规则及解析和分析逻辑，打包预生成同一指纹资源。
- [x] 重跑上述测试并记录结果。

### Task 2: 比较计算、严格读取与导出

**Files:** 新建 backend/app/report_comparison.py、backend/app/api/comparisons.py、backend/tests/test_report_comparison.py；修改 backend/app/api/__init__.py。

**Interfaces:** compare(a,b) -> dict（a,b,status,warnings,groups,quantitative）；POST /api/comparisons 接收 a_id,b_id；POST /api/comparisons/export 接收 a_id,b_id,digest,format。

- [x] 写 tests：重复 rule_id 保留；交换方向；AI 禁用分类；无效 JSON/ID 拒绝；旧元数据降级；合法白名单差值、零分母、NaN/bool；导出摘要改变返回409；HTML/MD注入仅作文本。
```python
result = compare(a, b)
assert len(result['groups'][0]['a']) == 2
assert result['groups'][0]['metrics'] == []
```
- [x] 执行 `python -m pytest backend/tests/test_report_comparison.py -q -p no:cacheprovider` 确认失败。
- [x] collections.defaultdict(list) 按规则分组；严格数据验证；比较快照含两边身份和质量；白名单数值严格有限/非bool；比例由计数重算百分点；摘要覆盖完整展示数据；导出动态文本全部转义。
- [x] 重跑上述测试，再执行 Task 1 测试验证集成。2026-10-26：45 passed（含历史导入管线与有限大数比例溢出回归）。

### Task 3: 两端比较流程与回归

**Files:** frontend/src/pages/{HistoryPage,ComparisonPage}.tsx、frontend/src/App.tsx、frontend/src/api/{types,endpoints}.ts、frontend/scripts/smoke.tsx；desktop_gui/{main,comparison_view}.py；backend/tests/test_desktop_workflow.py；README.md、docs/{TESTING,VERSION_PLAN,GETTING_STARTED}.md。

**Interfaces:** 客户端只消费 Task 2 返回值；选择变化递增请求代数，清空结果与导出。

- [x] 增加真实组件测试：两个不同报告才可提交；交换、快速切换、错误重试、分组过滤、保存取消；证据链接绑定各自capture_id。
```typescript
if (requestId !== generation.current) return;
setResult(response);
```
- [x] 执行 smoke/桌面测试观察新增断言失败，再实现独立比较组件和入口；未记录/仅并列/无命中状态明确展示。
- [x] `npm run build`、`npm run smoke`、全量 pytest、tools/review_checks.py、公开源码扫描；独立审查与网页视觉结果已记录在 docs/VERSION_PLAN.md，原生视觉仍待发布前验收。

源码同步须先校验 SOURCE_MANIFEST 基线、备份修改文件、逐文件校验 SHA-256；完成状态以目标项目备份目录的 SYNC_MANIFEST.json 中 `state=verified` 为准。不拷贝数据或运行时文件。
