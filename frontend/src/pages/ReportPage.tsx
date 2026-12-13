// 诊断报告页:选择捕获 -> 规则诊断或 AI 直达分析 -> 首页方式标识 + 三档分组/AI 文本 + 导出
import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams, Link } from 'react-router-dom';
import { api } from '../api/endpoints';
import type { Finding, Report } from '../api/types';
import { fullTime } from '../lib/format';
import { useApp } from '../store/appStore';
import { toastApiError, toastSuccess } from '../components/toast';
import QualityOverview from '../components/QualityOverview';

const TIER_META: Record<string, { label: string; cls: string; order: number }> = {
  confirmed: { label: '确诊故障', cls: 'tier-confirmed', order: 0 },
  suspect: { label: '疑似问题', cls: 'tier-suspect', order: 1 },
  potential: { label: '潜在风险', cls: 'tier-potential', order: 2 },
};

function normFindings(f: Report['findings']): Finding[] {
  if (Array.isArray(f)) return f;
  if (typeof f === 'string' && f.length > 0) {
    try {
      const p: unknown = JSON.parse(f);
      return Array.isArray(p) ? (p as Finding[]) : [];
    } catch {
      return [];
    }
  }
  return [];
}

function buildBrief(report: Report, findings: Finding[]): string {
  if (report.analysis_mode === 'ai_direct' || report.engine === 'ai-direct') {
    return '本报告由 AI 直达分析生成：已跳过本地规则引擎和知识库关联，结论请结合原始报文进一步核验。';
  }
  if (findings.length === 0) {
    return '本次抓包未命中报文检查规则引擎的确诊 / 疑似 / 潜在规则；未命中规则不等于网络健康，请结合抓包质量和分析范围核验。';
  }
  const counts = [
    ['confirmed', '确诊故障'],
    ['suspect', '疑似问题'],
    ['potential', '潜在风险'],
  ] as const;
  const parts = counts
    .map(([tier, label]) => {
      const n = findings.filter((f) => f.tier === tier).length;
      return n ? `${label} ${n} 项` : '';
    })
    .filter(Boolean);
  return `本次抓包共发现${parts.join('、')}，请结合证据帧和关联知识库进一步确认。`;
}

function FindingCard({ f, captureId, reportId }: { f: Finding; captureId: string; reportId: string }) {
  const nav = useNavigate();
  const meta = TIER_META[f.tier] ?? { label: f.tier, cls: 'tier-potential', order: 9 };
  const display = f.display_stats ?? [];
  const known = new Set(display.map((stat) => stat.key));
  const statEntries = [...display, ...Object.entries(f.stats ?? {})
    .filter(([key]) => !known.has(key))
    .map(([key, value]) => ({ key, label: key, value: value == null ? '未记录' :
      typeof value === 'object' ? JSON.stringify(value) : String(value) }))];
  return (
    <div className={`finding-card ${meta.cls}`}>
      <div className="finding-head">
        <span className="finding-title">{f.title}</span>
      </div>
      {(f.evidence_frames?.length ?? 0) > 0 && (
        <div className="finding-evidence">
          <span className="dim">证据帧:</span>
          {f.evidence_frames.slice(0, 30).map((no) => (
            <button
              key={no}
              className="frame-chip mono"
              title={`跳转到浏览页帧 ${no}`}
              onClick={() => nav(`/browse?capture=${encodeURIComponent(captureId)}&frame=${no}`, {state:{reportId}})}
            >
              {no}
            </button>
          ))}
          {f.evidence_frames.length > 30 && <span className="dim">…共 {f.evidence_frames.length} 帧</span>}
        </div>
      )}
      {f.suggestion && (
        <div className="finding-suggestion">
          <span className="dim">处置建议:</span>
          {f.suggestion}
        </div>
      )}
      <details className="report-details finding-details">
        <summary>统计与技术详情</summary>
        <div className="dim">规则编号：<code>{f.rule_id || '未记录'}</code></div>
        <dl className="finding-stat-list">
          {statEntries.map(({ key, label, value }) => (
            <div key={key}>
              <dt>{label}{label !== key && <code className="stat-key">{key}</code>}</dt>
              <dd>{value ?? '未记录'}</dd>
            </div>
          ))}
        </dl>
        {statEntries.length === 0 && <p className="dim">统计未记录</p>}
      </details>
      {(f.kb_ids?.length ?? 0) > 0 && (
        <details className="report-details knowledge-details">
          <summary>知识库（{f.kb_ids!.length} 篇）</summary>
          <div className="finding-kb">
            {f.kb_ids!.map((k) => (
              <button key={k} className="kb-chip" onClick={() => nav(`/kb?article_id=${encodeURIComponent(k)}`)}>
                {f.kb_titles?.[k] ?? k}
              </button>
            ))}
          </div>
        </details>
      )}
    </div>
  );
}

export default function ReportPage() {
  const [params, setParams] = useSearchParams();
  const syncCurrent = (id: string) => {
    const app = useApp.getState();
    if (app.currentId !== (id || null)) app.setCurrent(id || null);
  };
  const captures = useApp((s) => s.captures);
  const reportParam = params.get('report');
  const captureParam = params.get('capture');
  const autoStart = params.get('autostart') === '1';

  const [captureId, setCaptureId] = useState(captureParam ?? '');
  const [report, setReport] = useState<Report | null>(null);
  const [existing, setExisting] = useState<Report[]>([]);
  const [busy, setBusy] = useState(false);
  const [reportError, setReportError] = useState(false);
  const [progress, setProgress] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const [llmReady, setLlmReady] = useState(false);
  const [aiBusy, setAiBusy] = useState(false);
  const [settingsLoaded, setSettingsLoaded] = useState(false);
  const timerRef = useRef<number | null>(null);
  const autoStartedRef = useRef(false);
  const requestVersion = useRef(0);
  const listVersion = useRef(0);
  const selectedCapture = useRef(captureId);

  const resetPending = useCallback(() => {
    requestVersion.current += 1;
    setReportError(false);
    if (timerRef.current) window.clearInterval(timerRef.current);
    timerRef.current = null;
    setBusy(false);
    setAiBusy(false);
    setProgress(0);
    setReport(null);
  }, []);

  const selectCapture = useCallback((id: string) => {
    resetPending();
    selectedCapture.current = id;
    setCaptureId(id);
    syncCurrent(id);
    setExisting([]);
    autoStartedRef.current = false;
  }, [resetPending]);

  const loadReports = useCallback(async (cid: string) => {
    const version = ++listVersion.current;
    try {
      const list = await api.listReports(cid);
      if (version === listVersion.current && cid === selectedCapture.current) setExisting(list);
      return list;
    } catch {
      if (version === listVersion.current && cid === selectedCapture.current) setExisting([]);
      return [];
    }
  }, []);

  const viewReport = useCallback(async (id: string) => {
    resetPending();
    const version = requestVersion.current;
    try {
      const r = await api.getReport(id);
      if (version !== requestVersion.current) return;
      setReport(r);
      selectedCapture.current = r.capture_id;
      setCaptureId(r.capture_id);
      syncCurrent(r.capture_id);
    } catch (e) {
      if (version === requestVersion.current) {
        setReportError(true);
        toastApiError(e, '报告加载失败');
      }
    }
  }, [resetPending]);

  useEffect(() => {
    void api
      .getSettings()
      .then((s) => setLlmReady(Boolean(s.llm?.enabled && s.llm.base_url && s.llm.model)))
      .catch(() => setLlmReady(false))
      .finally(() => setSettingsLoaded(true));
  }, []);

  useEffect(() => {
    if (reportParam) {
      listVersion.current++;
      selectedCapture.current = '';
      setCaptureId('');
      setExisting([]);
      void viewReport(reportParam);
    }
    else selectCapture(captureParam ?? '');
  }, [reportParam, captureParam, viewReport, selectCapture]);

  useEffect(() => {
    if (captureId && (report ? report.capture_id === captureId : !reportParam)) void loadReports(captureId);
  }, [captureId, loadReports, reportParam, report?.id]);

  useEffect(
    () => () => {
      requestVersion.current += 1;
      listVersion.current += 1;
      if (timerRef.current) window.clearInterval(timerRef.current);
    },
    [],
  );

  const runAnalyze = useCallback(async () => {
    if (!captureId || busy || aiBusy) return;
    const version = ++requestVersion.current;
    setBusy(true);
    setProgress(4);
    setElapsed(0);
    setReport(null);
    const t0 = Date.now();
    timerRef.current = window.setInterval(() => {
      const sec = (Date.now() - t0) / 1000;
      setElapsed(sec);
      setProgress((p) => Math.min(92, p + Math.max(0.4, (95 - p) * 0.02)));
    }, 200);
    try {
      const r = await api.analyze(captureId);
      let rep = await api.getReport(r.report_id);
      if (version !== requestVersion.current) return;
      setReport(rep);
      // 规则报告先返回;LLM 只负责异步叙述,短轮询让客户无需手动刷新页面。
      if (llmReady && normFindings(rep.findings).length > 0) {
        for (let i = 0; i < 15 && !rep.narrative; i += 1) {
          await new Promise((resolve) => window.setTimeout(resolve, 800));
          if (version !== requestVersion.current) return;
          rep = await api.getReport(r.report_id);
          if (version !== requestVersion.current) return;
          setReport(rep);
        }
      }
      setProgress(100);
      toastSuccess('诊断完成');
    } catch (e) {
      if (version === requestVersion.current) {
        setReportError(true);
        toastApiError(e, '分析失败');
      }
    } finally {
      if (version === requestVersion.current) {
        if (timerRef.current) window.clearInterval(timerRef.current);
        timerRef.current = null;
        setBusy(false);
      }
    }
  }, [busy, aiBusy, captureId, llmReady]);

  const runAiDirect = useCallback(async () => {
    if (!captureId || busy || aiBusy) return;
    const version = ++requestVersion.current;
    setBusy(true);
    setProgress(8);
    setElapsed(0);
    setReport(null);
    const t0 = Date.now();
    timerRef.current = window.setInterval(() => {
      const sec = (Date.now() - t0) / 1000;
      setElapsed(sec);
      setProgress((p) => Math.min(92, p + Math.max(0.4, (95 - p) * 0.02)));
    }, 200);
    try {
      const r = await api.analyze(captureId, 'ai_direct');
      const rep = await api.getReport(r.report_id);
      if (version !== requestVersion.current) return;
      setReport(rep);
      setProgress(100);
      toastSuccess('AI 直达分析完成');
    } catch (e) {
      if (version === requestVersion.current) {
        setReportError(true);
        toastApiError(e, 'AI 直达分析失败');
      }
    } finally {
      if (version === requestVersion.current) {
        if (timerRef.current) window.clearInterval(timerRef.current);
        timerRef.current = null;
        setBusy(false);
      }
    }
  }, [busy, aiBusy, captureId]);

  const runAiAnalysis = async () => {
    if (!report || busy || aiBusy) return;
    const version = ++requestVersion.current;
    setAiBusy(true);
    try {
      const updated = await api.reportAi(report.id);
      if (version !== requestVersion.current) return;
      setReport(updated);
      toastSuccess('AI 分析完成');
    } catch (e) {
      if (version === requestVersion.current) toastApiError(e, 'AI 分析失败');
    } finally {
      if (version === requestVersion.current) setAiBusy(false);
    }
  };

  useEffect(() => {
    // URL changes render once with the previous capture state before the sync effect settles.
    if (!autoStart || !captureParam || captureId !== captureParam || reportParam ||
        !settingsLoaded || autoStartedRef.current || busy || aiBusy || report) return;
    const ready = captures.some((c) => c.id === captureId && c.status === 'ready');
    if (!ready) return;
    autoStartedRef.current = true;
    void runAnalyze();
  }, [autoStart, captureParam, reportParam, busy, aiBusy, captureId, captures, report, runAnalyze, settingsLoaded]);

  const canAnalyze = captures.some(c => c.id === captureId && c.status === 'ready')
    && (!reportParam || report?.capture_id === captureId);
  const stage = progress < 30 ? '提交分析请求…' : progress < 60 ? '规则诊断与可选 AI 辅助分析中…' : progress < 95 ? '关联知识库、整理处置建议…' : '生成报告…';
  const findings = report ? normFindings(report.findings) : [];
  const aiDirect = report?.analysis_mode === 'ai_direct' || report?.engine === 'ai-direct';
  const brief = report ? report.brief?.trim() || buildBrief(report, findings) : '';
  const grouped = (['confirmed', 'suspect', 'potential'] as const)
    .map((tier) => ({ tier, items: findings.filter((f) => (f.tier ?? '') === tier) }))
    .filter((g) => g.items.length > 0);

  return (
    <div className="page report-page">
      <div className="report-toolbar">
        <button className="btn primary" disabled={!canAnalyze || busy || aiBusy} onClick={() => void runAnalyze()}>
          {busy ? '分析中…' : '运行本地诊断'}
        </button>
        <button className="btn" disabled={!canAnalyze || busy || aiBusy || !llmReady} onClick={() => void runAiDirect()}>
          {busy ? '分析中…' : 'AI 直达分析'}
        </button>
        {existing.length > 0 && (
          <select value={report?.id ?? ''} aria-label="历史报告" onChange={(e) => e.target.value && setParams({report:e.target.value})}>
            <option value="">已有报告({existing.length})</option>
            {existing.map((r) => (
              <option key={r.id} value={r.id}>
                {fullTime(r.created_at)}
              </option>
            ))}
          </select>
        )}
        {busy && (
          <>
            <div className="progress-bar">
              <div style={{ width: `${progress}%` }} />
            </div>
            <span className="dim">
              {stage}({elapsed.toFixed(1)}s)
            </span>
          </>
        )}
      </div>

      <div className="analysis-privacy">
        {llmReady ? 'AI 已启用。规则命中后会发送诊断摘要，直达分析会发送抓包摘要并跳过本地规则。'
          : '本地规则可离线使用。启用 AI 后才会发送摘要。'} <Link to="/settings">检查 AI 设置</Link>
      </div>
      {!report && !busy && (
        <section className="report-start">
          <h2>{reportParam ? (reportError ? '报告加载失败' : '读取历史报告') : captureId ? '准备诊断' : '选择一份抓包开始诊断'}</h2>
          {reportParam && reportError && <button className="btn" onClick={() => void viewReport(reportParam)}>重试加载报告</button>}
          {!reportParam && <>
            <p>{captureId ? '运行本地规则，查看问题、处置建议和对应的证据帧。' : '从顶部选择已导入的抓包，或点击「导入文件」。'}</p>
            {existing[0] && <button className="btn" onClick={() => setParams({report:existing[0].id})}>
              查看最近报告 · {fullTime(existing[0].created_at)}
            </button>}
            <Link to="/history">全部历史报告</Link>
          </>}
        </section>
      )}

      {report && (
        <div className="report-grid">
          <div className="report-main">
            <div className="report-head">
              <h2>诊断报告</h2>
              <span className={`status-chip ${aiDirect ? 'status-ready' : 'status-importing'}`}>
                {aiDirect ? 'AI 直达分析' : '本地规则引擎'}
              </span>
              <div className="spacer" />
              <span className="raw-warning">原文未脱敏，分享前请检查</span>
              <a className="btn" href={api.reportExportUrl(report.id, 'md')} download>
                导出 Markdown
              </a>
              <a className="btn" href={api.reportExportUrl(report.id, 'html')} download>
                导出 HTML
              </a>
            </div>

            <div className={`report-summary report-analysis-mode ${aiDirect ? 'ai-direct' : ''}`}>
              {aiDirect
                ? 'AI 直达分析：已跳过本地规则引擎和知识库关联，以下内容由 AI 根据抓包摘要生成，请结合原始报文核验。'
                : '本地规则引擎分析：报告结论来自确定性规则，AI 辅助分析只做文字复述。'}
            </div>

            <div className="report-summary report-brief">
              <div className="report-brief-title">简报</div>
              <div>{brief}</div>
              {findings.some(f => f.evidence_frames?.length) &&
                <div className="report-brief-hint">点击证据帧可查看原始报文。</div>}
              {report.quality_overview?.notices.filter(n => /^(存在截断帧|长度检测仅|此历史报告)/.test(n))
                .map(n => <p className="raw-warning" key={n}>{n}</p>)}
            </div>
            <details className="report-details">
              <summary>抓包质量与分析范围</summary>
              <QualityOverview overview={report.quality_overview} />
            </details>
            {(report.id || report.summary || report.coverage) && (
              <details className="report-details report-technical">
                <summary>报告技术详情</summary>
                <div className="dim">报告编号：<code>{report.id || '未记录'}</code></div>
            {report.summary && (
              <div className="report-summary report-summary-technical">
                <span className="dim">{aiDirect ? 'AI 分析摘要：' : '规则摘要：'}</span>
                {report.summary}
              </div>
            )}
            {report.coverage && (
              aiDirect ? (
                <div className="report-coverage dim">抓包共 {report.coverage.frame_count ?? '未记录'} 帧，实际抽样 {report.coverage.sampled_frames ?? '未记录'} 帧；未运行本地规则覆盖统计。</div>
              ) : (
                <div className="report-coverage dim">
                  专家告警覆盖：error {report.coverage.expert_errors ?? '未记录'} / warn {report.coverage.expert_warns ?? '未记录'}，
                  未被规则覆盖 {report.coverage.unconsumed ?? '未记录'} 帧
                </div>
              )
            )}

              </details>
            )}

            {grouped.length === 0 && (
              <div className="dim">
                {aiDirect ? '本次为 AI 直达分析，未运行本地规则，因此不提供规则命中列表。' : '未命中本地规则；请结合抓包质量和分析范围继续排查。'}
              </div>
            )}

            {grouped.map((g) => {
              const meta = TIER_META[g.tier];
              return (
                <div key={g.tier} className={`tier-section ${meta.cls}`}>
                  <div className="tier-head">
                    {meta.label}({g.items.length})
                  </div>
                  {g.items.map((f, i) => (
                    <FindingCard key={`${f.rule_id}-${i}`} f={f} captureId={report.capture_id} reportId={report.id} />
                  ))}
                </div>
              );
            })}
          </div>

          {report.narrative ? (
            <aside className="ai-panel">
              <div className="ai-panel-head">
                <h3>{aiDirect ? 'AI 直达分析结果' : 'AI 辅助分析（可选）'}</h3>
                <button className="btn small" disabled={busy || aiBusy || !llmReady} onClick={() => void runAiAnalysis()}>
                  {aiBusy ? '分析中…' : 'AI 分析'}
                </button>
              </div>
              <div className="narrative">{report.narrative}</div>
            </aside>
          ) : (
            <aside className="ai-status-bar">
              <b>{aiDirect ? 'AI 直达分析:' : 'AI 辅助分析:'}</b>
              <button className="btn small" disabled={busy || aiBusy || !llmReady} onClick={() => void runAiAnalysis()}>
                {aiBusy ? '分析中…' : 'AI 分析'}
              </button>
              {llmReady ? <span>{busy ? '正在等待 AI 叙述' : '暂无 AI 叙述'}</span> : <><span>未配置 LLM，本地规则仍可用。</span><Link to="/settings">到设置页启用</Link></>}
            </aside>
          )}
        </div>
      )}
    </div>
  );
}
