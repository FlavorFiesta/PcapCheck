import { useEffect, useRef, useState } from 'react';
import { api } from '../api/endpoints';
import { ApiError } from '../api/client';
import { fetchExport, saveBlob } from '../api/download';
import type { DiagnosticPreview } from '../api/types';
import './DiagnosticBundle.css';

export default function DiagnosticBundle() {
  const [logs,setLogs]=useState(false), [busy,setBusy]=useState(false), [saving,setSaving]=useState(false);
  const [preview,setPreview]=useState<DiagnosticPreview|null>(null),[error,setError]=useState('');
  const [elapsed,setElapsed]=useState(0);
  const generation=useRef(0);
  useEffect(()=>()=>{generation.current++;},[]);
  useEffect(()=>{
    if(!busy)return;
    const start=Date.now();setElapsed(0);
    const timer=window.setInterval(()=>setElapsed(Math.floor((Date.now()-start)/1000)),1000);
    return ()=>window.clearInterval(timer);
  },[busy]);
  function change(value:boolean) {
    generation.current++;setLogs(value);setPreview(null);setBusy(false);setSaving(false);setError('');
  }
  async function generate() {
    if(busy)return;
    const id=++generation.current;setBusy(true);setPreview(null);setSaving(false);setError('');
    try { const p=await api.previewDiagnosticBundle(logs);if(id===generation.current)setPreview(p); }
    catch(e) {if(id===generation.current)setError(e instanceof Error?e.message:String(e));}
    finally {if(id===generation.current)setBusy(false);}
  }
  async function save() {
    if(!preview||saving)return;
    const id=generation.current;setSaving(true);setError('');
    try {
      const blob=await fetchExport('/api/diagnostics/bundle/export',{token:preview.token,digest:preview.digest});
      if(id===generation.current)saveBlob(blob,'报文检查-诊断包.zip');
    } catch(e) {
      if(id!==generation.current)return;
      setError(e instanceof Error?e.message:String(e));
      if(e instanceof ApiError && [409,410].includes(e.status))setPreview(null);
    } finally {if(id===generation.current)setSaving(false);}
  }
  return <section className="diagnostic-bundle" aria-label="脱敏诊断包">
    <h3>脱敏诊断包</h3>
    <p>用于排查软件自身问题。先预览内容，再保存到本机；不会自动发送。</p>
    <p className="dim">固定包含环境、依赖和已保存设置的开关摘要。排除抓包、数据库、完整配置、报告正文及原始日志。</p>
    <label className="diagnostic-option"><input type="checkbox" aria-label="包含近期脱敏日志" checked={logs} onChange={e=>change(e.target.checked)}/>包含近期脱敏日志（仅已知结构事件）</label>
    <div className="diagnostic-actions"><button className="btn" disabled={busy} onClick={()=>void generate()}>{busy?'正在生成…':'生成预览'}</button>
      <button className="btn primary" disabled={!preview||saving||busy} onClick={()=>void save()}>{saving?'正在保存…':'保存 ZIP'}</button>
      {busy&&<span role="status">正在检查本机环境，已用 {elapsed} 秒…</span>}</div>
    {error&&<p className="err-text" role="alert">{error}</p>}
    {preview&&<div>
      <p><strong>ZIP 大小：{preview.size.toLocaleString('zh-CN')} 字节</strong> · {preview.files.length} 个文件 · 预览 10 分钟内有效</p>
      <p className="dim">仅保留允许字段，未知日志会被省略。分享前请再次检查下方实际内容。</p>
      <p>省略信息：{JSON.stringify(preview.omissions)}</p>
      <div className="diagnostic-preview" aria-label="诊断包实际文件内容">{preview.files.map(f=><section key={f.name}>
        <h4>{f.name} <span className="dim">{f.size.toLocaleString('zh-CN')} 字节</span></h4><pre>{f.content}</pre>
      </section>)}</div>
    </div>}
  </section>;
}
