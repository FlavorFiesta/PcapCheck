# 脱敏诊断包 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox syntax for tracking.

**Goal:** 设置页预览并保存仅含允许字段的本地诊断 ZIP。

**Architecture:** 独立采集及安全日志模块生成固定文件；预览冻结 UTF-8 和 ZIP 字节；线程安全内存缓存以 token+digest 导出。

**Tech Stack:** Python / zipfile / FastAPI / Tk / React。

**Spec:** ../specs/2026-10-25-diagnostic-bundle-design.md（用户已确认）

## Global Constraints

- 基础信息固定包含，日志默认不选；不联网发送、不调用 AI、不启动抓包。
- 不压缩目录，不含抓包、数据库、完整设置、报告、密钥、路径、主机名、接口身份或原始日志。
- 最多 8 份、每份内容与 ZIP 均不超过 1 MiB，10 分钟到期；固定扁平文件名。
- 不发布、不升级正式版本；沿用比较任务统一的版本源。

### Task 1: 安全摘要、日志和缓存 API

**Files:** backend/app/{diagnostic_bundle,safe_events}.py、backend/app/api/diagnostics.py、backend/app/api/__init__.py；backend/tests/test_diagnostic_bundle.py。

**Interfaces:** POST /api/diagnostics/bundle/preview {include_logs:bool} -> {token,digest,files,size,omissions}；POST /api/diagnostics/bundle/export {token,digest} -> ZIP bytes。

- [x] 写隔离测试，植入 URL/key/IP/path/Unicode 等秘密；未选日志不读；未知行丢弃；已知完整行只提取结构字段；链接拒绝、大小边界；ZIP逐文件扫描；缓存容量/到期/摘要不符/预览后设置变化。
```python
assert original_secret not in b''.join(files.values()).decode('utf-8')
assert export(token, digest) == frozen_zip
```
- [x] 跑 `python -m pytest backend/tests/test_diagnostic_bundle.py -q -p no:cacheprovider` 确认失败。
- [x] 按固定字段重建摘要，错误用固定码；日志最多尾部256KiB/2000完整行/4096字节单行；已知完整事件格式重建，不输出自由文本；请求仅分类路由，不输出路径或ID；地址如存在经验证后代号化。
- [x] 生成 README/environment/dependencies/settings-summary/manifest 与可选recent-events；SHA256覆盖文件；锁保护有界TTL缓存；禁缓存响应；token仅POST正文；422输入结构错误可保留FastAPI标准，语义错误明确400/409/410。
- [x] 重跑测试并检查 Host/Origin 保护和无网络/抓包副作用。

### Task 2: 两端预览保存与验收

**Files:** frontend/src/components/DiagnosticBundle.tsx、frontend/src/pages/SettingsPage.tsx、frontend/src/api/endpoints.ts、frontend/scripts/smoke.tsx；desktop_gui/{diagnostic_view,main}.py；backend/tests/test_desktop_workflow.py；README.md、docs/{GETTING_STARTED,TESTING,VERSION_PLAN}.md。

**Interfaces:** 使用 Task 1 API；预览状态绑定包含项和请求代数；导出只用当前token+digest。

- [x] 增加组件测试：日志默认false；变更选项清空；旧响应忽略；重复提交禁用；到期提示重新预览；取消保存不写文件；BlobURL释放。
```typescript
setPreview(null);
generation.current += 1;
```
- [x] 跑组件测试确认失败，再实现可滚动逐文件只读预览、大小与省略计数、耗时和分享前复核提醒；保存失败允许同快照重试。
- [x] 全量 pytest、review_checks、前端build/smoke、公开源码扫描；实际 HTTP ZIP 逐文件与预览一致、摘要及清单验证。首次独立安全审查问题已修复并由主执行回归，详细结果见 docs/VERSION_PLAN.md。
- [ ] 发布前补齐原生桌面视觉/高 DPI 和安全修复第二轮独立复核；这些未通过的验收不标完成。

源码同步须先校验 SOURCE_MANIFEST 基线、备份修改文件、逐文件校验 SHA-256；完成状态以目标项目备份目录的 SYNC_MANIFEST.json 中 `state=verified` 为准。不复制运行数据或旧安装包。
