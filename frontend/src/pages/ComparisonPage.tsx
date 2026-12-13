import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api } from '../api/endpoints';
import { ApiError } from '../api/client';
import type { Comparison, Finding, Report } from '../api/types';
import { fetchExport, saveBlob } from '../api/download';
import { fullTime } from '../lib/format';
import QualityOverview from '../components/QualityOverview';
import './ComparisonPage.css';

const categories = { all: '全部规则组', new: '新出现', not_seen: '本次未再命中', persistent: '持续存在', parallel: '仅并列查看' };
const number = (v: number|null) => v === null ? '不可比较' : v.toLocaleString('zh-CN', {maximumFractionDigits: 6});
function Findings({ values, capture }: {values: Finding[]; capture: string}) {
  return <>{values.length === 0 ? <p className="dim">无规则记录</p> : values.map((f,i) => <section className="comparison-finding" key={i}>
    <h4>{String(f.title ?? f.rule_id)}</h4><span className="dim">等级：{({confirmed:'确诊',suspect:'疑似',potential:'潜在'} as Record<string,string>)[f.tier] ?? String(f.tier)}</span>
    <dl>{Object.entries(f.stats ?? {}).map(([k,v]) => <div key={k}><dt>{k}</dt><dd>{v === null ? '未记录' : typeof v==='object' ? JSON.stringify(v) : String(v)}</dd></div>)}</dl>
    {f.suggestion && <p>{String(f.suggestion)}</p>}
    <div className="comparison-evidence">{Array.isArray(f.evidence_frames) && f.evidence_frames.filter(n=>Number.isInteger(n)&&n>0).map((n,j)=><Link key={j} to={`/browse?capture=${encodeURIComponent(capture)}&frame=${n}`}>证据帧 {n}</Link>)}</div>
  </section>)}</>;
}

export default function ComparisonPage() {
  const [params, setParams] = useSearchParams();
  const a = params.get('a') ?? '', b = params.get('b') ?? '';
  const [reports,setReports] = useState<Report[]>([]);
  const [listBusy,setListBusy] = useState(true),[listError,setListError] = useState(''),[listAttempt,setListAttempt] = useState(0);
  const [result,setResult] = useState<Comparison|null>(null);
  const [error,setError] = useState('');
  const [busy,setBusy] = useState(false), [saving,setSaving] = useState(false);
  const [filter,setFilter] = useState('all');
  const generation = useRef(0);
  useEffect(() => { let alive=true;setListBusy(true);setListError(''); api.listReports().then(r=>{if(alive)setReports(r);}).catch(e=>{if(alive)setListError(String(e));}).finally(()=>{if(alive)setListBusy(false);}); return ()=>{alive=false;}; }, [listAttempt]);
  useEffect(()=>()=>{generation.current++;},[]);
  useEffect(() => { generation.current++; setResult(null);setError('');setBusy(false);setSaving(false);setFilter('all'); }, [a,b]);
  function select(aa:string,bb:string) {
    generation.current++; setResult(null);setError('');setBusy(false);setSaving(false);
    setParams({a:aa,b:bb});
  }
  async function compare() {
    if (!a || !b || a===b || busy) return;
    const id=++generation.current; setResult(null);setError('');setBusy(true);setSaving(false);
    try { const r=await api.compareReports(a,b); if(id===generation.current)setResult(r); }
    catch(e) { if(id===generation.current)setError(e instanceof Error?e.message:String(e)); }
    finally { if(id===generation.current)setBusy(false); }
  }
  async function download(format:'html'|'md') {
    if(!result || saving) return;
    const id=generation.current; setSaving(true);setError('');
    try {
      const blob=await fetchExport('/api/comparisons/export',{a_id:result.a.id,b_id:result.b.id,digest:result.digest,format});
      if(id===generation.current)saveBlob(blob,`报文检查-报告对比.${format}`);
    } catch(e) { if(id===generation.current){setError(e instanceof Error?e.message:String(e));if(e instanceof ApiError&&[400,404,409].includes(e.status))setResult(null);} }
    finally { if(id===generation.current)setSaving(false); }
  }
  const label=(r:Report)=>`${r.capture_name ?? r.capture_id} · ${fullTime(r.created_at)} · ${r.analysis_mode==='rules'?'规则':r.analysis_mode==='ai_direct'?'AI':'未知方式'} · ${r.id.slice(0,12)}`;
  return <div className="page comparison-page">
    <Link to="/history">返回历史报告</Link><h2>报告对比</h2><p className="dim">选择两份已保存报告，查看从基准 A 到对照 B 的变化。</p>
    {listBusy&&<p role="status">正在加载可选报告…</p>}
    {listError&&<p role="alert" className="err-text">报告列表加载失败：{listError} <button className="btn" onClick={()=>setListAttempt(n=>n+1)}>重试加载报告</button></p>}
    {!listBusy&&!listError&&!reports.length&&<p>暂无历史报告，请先导入抓包并生成报告。</p>}
    <div className="comparison-selectors">{(['a','b'] as const).map(side=><label key={side}>{side==='a'?'基准 A':'对照 B'}
      <select aria-label={side==='a'?'基准 A':'对照 B'} value={side==='a'?a:b} onChange={e=>select(side==='a'?e.target.value:a,side==='b'?e.target.value:b)}>
        <option value="">选择报告</option>{![...reports.map(r=>r.id),''].includes(side==='a'?a:b)&&<option value={side==='a'?a:b}>{listBusy?'报告身份加载中…':listError?'报告列表尚未加载':'报告未找到，请重新选择'}</option>}
        {reports.map(r=><option value={r.id} key={r.id}>{label(r)}</option>)}
      </select></label>)}</div>
    <div className="comparison-actions"><button className="btn primary" disabled={!a||!b||a===b||busy} onClick={()=>void compare()}>{busy?'正在比较…':'开始对比'}</button>
      <button className="btn" disabled={!a&&!b} onClick={()=>select(b,a)}>交换 A/B</button>
      <span className="dim">{!a||!b?'请选择基准和对照报告。':a===b?'请选择两个不同报告。':'差值按 B − A 显示。'}</span></div>
    {error&&<p role="alert" className="err-text">{error}</p>}
    {busy&&<p role="status">正在读取保存的报告并比较…</p>}
    {result&&<>
      <div className="comparison-identities">{(['a','b'] as const).map(side=><section key={side}><h3>{side==='a'?'基准 A':'对照 B'} · {result[side].capture_name ?? '原抓包未记录'}</h3>
        <p className="dim">{fullTime(result[side].created_at)} · {result[side].analysis_mode??'未知方式'}<br/>报告 {result[side].id}</p>
        <p className="dim">应用版本：{String(result[side].comparison_context?.application_version??'未记录')} · 解析器：{String(result[side].comparison_context?.decoder_version??'未记录')}</p>
        <details><summary>查看比较依据</summary><p className="dim">规则指纹：{String(result[side].comparison_context?.rules_fingerprint??'未记录')}<br/>导入指纹：{String(result[side].comparison_context?.import_fingerprint??'未记录')}</p></details>
        <QualityOverview overview={result[side].quality_overview}/>
        {(result[side].summary||result[side].narrative)&&<details><summary>查看保存的摘要 / AI 文字（未作语义比较）</summary><p style={{whiteSpace:'pre-wrap'}}>{result[side].summary}</p><p style={{whiteSpace:'pre-wrap'}}>{result[side].narrative}</p></details>}
      </section>)}</div>
      <section className="comparison-limits"><h3>{result.status}</h3><ul>{result.warnings.map((w,i)=><li key={i}>{w}</li>)}</ul></section>
      <div className="comparison-actions"><label>分组筛选 <select aria-label="分组筛选" value={filter} onChange={e=>setFilter(e.target.value)}>{Object.entries(categories).filter(([k])=>k==='all'||result.counts[k]).map(([k,v])=><option key={k} value={k}>{v}{k!=='all'?`（${result.counts[k]}）`:''}</option>)}</select></label>
        <button className="btn" disabled={saving} onClick={()=>void download('html')}>导出 HTML</button><button className="btn" disabled={saving} onClick={()=>void download('md')}>导出 Markdown</button></div>
      {result.groups.length===0&&<p>两份报告均没有规则记录；不代表网络健康。</p>}
      {result.groups.filter(g=>filter==='all'||g.category===filter).map(g=><article className="comparison-group" key={g.rule_id}>
        <h3>{g.label} · {g.rule_id}</h3>
        <div className="comparison-sides">{(['a','b'] as const).map(side=><section key={side}><h4>{side.toUpperCase()} · 报告记录数 {g[side].length}</h4>
          <p className="dim">等级分布：{Object.entries(g[`${side}_tiers`]).map(([k,n])=>`${({confirmed:'确诊',suspect:'疑似',potential:'潜在'} as Record<string,string>)[k]??k} ${n}`).join(' · ')||'无记录'}</p>
          <Findings values={g[side]} capture={result[side].capture_id}/></section>)}</div>
        {g.metrics.length>0&&<div className="comparison-metrics"><table className="data-table"><caption>同口径指标 · 算术差值不代表改善或恶化</caption><thead><tr><th>指标</th><th>A</th><th>B</th><th>B − A</th></tr></thead><tbody>{g.metrics.map(m=><tr key={m.key}><td>{m.label}</td><td>{number(m.a)}{m.unit==='百分点'?'%':''}</td><td>{number(m.b)}{m.unit==='百分点'?'%':''}</td><td>{number(m.delta)} {m.unit}</td></tr>)}</tbody></table></div>}
      </article>)}
    </>}
  </div>;
}
