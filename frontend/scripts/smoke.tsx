// 全路由渲染冒烟测试(数据走 src/api/mock.ts 的 mock 路径)。
// 由 scripts/smoke-run.cjs 准备好 jsdom 环境后加载本模块,逐路由 createRoot 真实渲染,
// 断言关键 UI 出现且 root 不为空。任何渲染期异常都会导致对应路由 root 为空而被捕获。
import { createRoot } from 'react-dom/client';
import { MemoryRouter, useNavigate, useLocation } from 'react-router-dom';
import { api } from '../src/api/endpoints';
import { ApiError } from '../src/api/client';
import ReportPage from '../src/pages/ReportPage';
import App from '../src/App';
import ErrorBoundary from '../src/components/ErrorBoundary';
import { TreeNode, isTreeEnvelope, normTreeNode } from '../src/components/ProtocolTree';
import { absTime } from '../src/lib/format';
import { useApp } from '../src/store/appStore';
import TopBar from '../src/components/TopBar';
import { useFrames } from '../src/store/framesStore';
import { runSwitchingTests } from './switching-tests';

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function Thrower() {
  throw new Error('boom-测试渲染异常');
}

/** 验证顶层 ErrorBoundary:渲染期异常必须显示中文错误卡片,绝不允许黑屏 */
async function testBoundary(): Promise<boolean> {
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  root.render(
    <ErrorBoundary>
      <Thrower />
    </ErrorBoundary>,
  );
  await sleep(300);
  const html = container.innerHTML;
  const ok = html.includes('界面出现未捕获的渲染异常') && html.includes('boom-测试渲染异常') && html.includes('重试');
  console.log(ok ? '[PASS] ErrorBoundary 兜底(中文错误卡片 + 异常消息 + 重试按钮)' : `[FAIL] ErrorBoundary 未生效: ${html.slice(0, 300)}`);
  return ok;
}

/** 验证协议树新形状({"no":N,"tree":[...]})与时间 UTC 口径 */
async function testTreeShapeAndTime(): Promise<boolean> {
  // 1) 时间语义:epoch 0 必须渲染为 UTC 且带标注
  const t0 = absTime(0);
  const timeOk = t0 === '1970-01-01 00:00:00.000 UTC';
  console.log(timeOk ? `[PASS] 帧绝对时间 UTC 口径: absTime(0) = ${t0}` : `[FAIL] absTime(0) = ${t0}`);

  // 2) 新形状检测与降级
  const envelope = {
    no: 10,
    tree: [
      {
        label: 'Frame 10: 114 bytes on wire',
        children: [
          { label: 'eth', children: [{ label: 'eth.src', value: 'aa:bb:cc:dd:ee:ff' }] },
          { label: 'empty-children', children: [] },
        ],
      },
    ],
  };
  const shapeOk = isTreeEnvelope(envelope) && !isTreeEnvelope([{ _source: { layers: {} } }]);
  console.log(shapeOk ? '[PASS] 协议树形状检测:新 tree 信封识别 / 旧 tshark 信封降级' : '[FAIL] 协议树形状检测失败');

  // 3) 新形状节点归一 + 真实渲染(层级、label 全文、value)
  const rootNode = normTreeNode((envelope as { tree: unknown[] }).tree[0]);
  let renderOk = false;
  if (rootNode) {
    const container = document.createElement('div');
    document.body.appendChild(container);
    const r = createRoot(container);
    r.render(<TreeNode node={rootNode} depth={0} />);
    await sleep(200);
    const html = container.innerHTML;
    renderOk =
      html.includes('Frame 10: 114 bytes on wire') &&
      html.includes('eth.src') &&
      html.includes('aa:bb:cc:dd:ee:ff') &&
      html.includes('ptree-children');
    console.log(
      renderOk
        ? '[PASS] 协议树新形状渲染:label 全文 + value + 层级缩进线(ptree-children)'
        : `[FAIL] 协议树新形状渲染异常: ${html.slice(0, 300)}`,
    );
  } else {
    console.log('[FAIL] normTreeNode 返回空');
  }
  return timeOk && shapeOk && renderOk;
}

interface Case {
  name: string;
  path: string;
  expect: string[];
}

const CASES: Case[] = [
  {
    name: '浏览页(报文列表)',
    path: '/browse?capture=mock-0001',
    expect: ['192.168.1.100', '协议树', '帧信息', '重传'],
  },
  {
    name: '诊断报告页(三档卡片)',
    path: '/report?report=mock-rpt-001',
    expect: ['简报', '原文未脱敏', '确诊故障', '疑似问题', '潜在风险', 'R01_RETRANS_STORM', '处置建议', '未配置 LLM'],
  },
  {
    name: '历史页',
    path: '/history',
    expect: ['mock-office.pcapng', '查看'],
  },
  {
    name: '实时抓包页',
    path: '/live',
    expect: ['自动滚底', '开始', 'Loopback'],
  },
  {
    name: '知识库页',
    path: '/kb',
    expect: ['TCP 重传与重传风暴'],
  },
  {
    name: '知识库短号',
    path: '/kb?q=r03',
    expect: ['DNS 解析失败', '规则说明'],
  },
  {
    name: '知识库空结果',
    path: '/kb?q=不存在的专题',
    expect: ['没有匹配的文章'],
  },
  {
    name: '设置页',
    path: '/settings',
    expect: ['tshark 路径', '保存设置'],
  },
];

async function testReportCaptureNavigation(): Promise<boolean> {
  const original = { listReports: api.listReports, getSettings: api.getSettings };
  api.listReports = async () => [];
  api.getSettings = async () => ({ llm: { enabled: false } });
  let navigate: ReturnType<typeof useNavigate> | undefined;
  let url = '';
  function Harness() {
    navigate = useNavigate();
    url = useLocation().search;
    return <><TopBar/><ReportPage /></>;
  }
  const container = document.createElement('div');
  document.body.appendChild(container);
  const root = createRoot(container);
  try {
    root.render(<MemoryRouter initialEntries={['/report?capture=mock-0001']}><Harness /></MemoryRouter>);
    await sleep(200);
    navigate!('/report');
    await sleep(100);
    const cleared = container.querySelector('select')?.value === '';
    navigate!('/report?capture=mock-0001');
    await sleep(100);
    const selected = container.querySelector('select')?.value === 'mock-0001';
    const ok = cleared && selected && url === '?capture=mock-0001';
    console.log(ok ? '[PASS] 报告页查询参数变化同步当前文件' : '[FAIL] 报告页 URL 和选中文件不同步');
    return ok;
  } finally {
    root.unmount(); container.remove(); Object.assign(api, original);
  }
}

async function testStaleAnalysisResults(): Promise<boolean> {
  const original = { listReports: api.listReports, getSettings: api.getSettings,
    analyze: api.analyze, getReport: api.getReport };
  api.listReports = async () => [];
  api.getSettings = async () => ({ llm: { enabled: true, base_url: 'https://invalid.example', model: 'fake' } });
  let ok = true;
  try {
    for (const mode of ['rules', 'ai_direct'] as const) {
      let complete: ((r: { report_id: string }) => void) | undefined;
      api.analyze = () => new Promise((resolve) => { complete = resolve; });
      api.getReport = async () => ({ id: 'stale-report', capture_id: 'mock-0001',
        findings: [], summary: 'STALE_RESULT_MUST_NOT_APPEAR', narrative: 'ready' });
      let navigate: ReturnType<typeof useNavigate> | undefined;
      function Harness() { navigate = useNavigate(); return <><TopBar/><ReportPage /></>; }
      const container = document.createElement('div'); document.body.appendChild(container);
      const root = createRoot(container);
      try {
        root.render(<MemoryRouter initialEntries={['/report?capture=mock-0001']}><Harness /></MemoryRouter>);
        await sleep(200);
        const text = mode === 'rules' ? '运行本地诊断' : 'AI 直达分析';
        const button = [...container.querySelectorAll('button')].find(b => b.textContent === text);
        button?.click();
        await sleep(50);
        navigate!('/report');
        await sleep(100);
        if (!complete) throw new Error('Analysis request was not started');
        complete({ report_id: 'stale-report' });
        await sleep(100);
        const pass = container.querySelector('select')?.value === '' &&
          !container.textContent?.includes('STALE_RESULT_MUST_NOT_APPEAR');
        console.log(`${pass ? '[PASS]' : '[FAIL]'} ${mode} 旧分析结果不覆盖新选择`);
        ok = pass && ok;
      } finally { root.unmount(); container.remove(); }
    }
  } finally { Object.assign(api, original); }
  return ok;
}

async function testAnalysisRequestsAreExclusive(): Promise<boolean> {
  const original = { listReports: api.listReports, getSettings: api.getSettings,
    analyze: api.analyze, getReport: api.getReport, reportAi: api.reportAi };
  const report = { id: 'busy-report', capture_id: 'mock-0001', findings: [{rule_id:'R05', tier:'confirmed', title:'测试命中'}], summary: 'BUSY_REPORT' };
  let reads = 0;
  let aiCalls = 0;
  let finishAi: ((value: typeof report) => void) | undefined;
  api.listReports = async () => [];
  api.getSettings = async () => ({ llm: { enabled: true, base_url: 'https://invalid.example', model: 'fake' } });
  api.analyze = async () => ({ report_id: report.id });
  api.getReport = async () => ({ ...report, narrative: ++reads > 1 ? 'ready' : undefined });
  api.reportAi = () => { aiCalls += 1; return new Promise(resolve => { finishAi = resolve; }); };
  const container = document.createElement('div'); document.body.appendChild(container);
  const root = createRoot(container);
  const button = (text: string) => [...container.querySelectorAll('button')].find(b => b.textContent === text);
  try {
    root.render(<MemoryRouter initialEntries={['/report?capture=mock-0001']}><ReportPage /></MemoryRouter>);
    await sleep(200);
    button('运行本地诊断')!.click();
    await sleep(100);
    const aiBlockedWhilePolling = button('AI 分析')?.disabled === true;
    button('AI 分析')?.click();
    const noConcurrentAi = aiCalls === 0;
    await sleep(1000);
    const pollingCompleted = button('运行本地诊断')?.disabled === false;
    button('AI 分析')?.click();
    await sleep(100);
    const analysisBlockedWhileAi = button('运行本地诊断')?.disabled === true && button('AI 直达分析')?.disabled === true;
    finishAi?.(report);
    await sleep(100);
    const recovered = button('运行本地诊断')?.disabled === false && button('AI 分析')?.disabled === false;
    const ok = aiBlockedWhilePolling && noConcurrentAi && pollingCompleted && analysisBlockedWhileAi && recovered;
    console.log(ok ? '[PASS] 规则叙述轮询与手动 AI 分析互斥且结束后恢复按钮' : '[FAIL] 分析请求并发导致进度或按钮状态错误');
    return ok;
  } finally { root.unmount(); container.remove(); Object.assign(api, original); }
}

async function testAutoStartTargetsNewCapture(): Promise<boolean> {
  const savedCaptures = useApp.getState().captures;
  const original = { listCaptures: api.listCaptures, listReports: api.listReports,
    getSettings: api.getSettings, analyze: api.analyze, getReport: api.getReport };
  const requests: string[] = [];
  api.listCaptures = async () => [...savedCaptures, { ...savedCaptures[0], id: 'mock-0002', name: 'second.pcap' }];
  api.listReports = async () => [];
  api.getSettings = async () => ({ llm: { enabled: false } });
  api.analyze = async (id: string) => { requests.push(id); return { report_id: id }; };
  api.getReport = async (id: string) => ({ id, capture_id: id, findings: [], summary: 'AUTO_REPORT' });
  let navigate: ReturnType<typeof useNavigate> | undefined;
  function Harness() { navigate = useNavigate(); return <><TopBar/><ReportPage /></>; }
  const container = document.createElement('div'); document.body.appendChild(container);
  const root = createRoot(container);
  try {
    root.render(<MemoryRouter initialEntries={['/report?capture=mock-0001']}><Harness /></MemoryRouter>);
    await sleep(200);
    navigate!('/report?capture=mock-0002&autostart=1');
    await sleep(200);
    const ok = requests.length === 1 && requests[0] === 'mock-0002' &&
      container.querySelector('select')?.value === 'mock-0002';
    console.log(ok ? '[PASS] 导航后自动诊断只分析新文件' : `[FAIL] 自动诊断分析了错误文件: ${requests.join(', ')}`);
    return ok;
  } finally {
    root.unmount(); container.remove(); Object.assign(api, original);
    useApp.setState({ captures: savedCaptures });
  }
}

async function testQualityOverview(): Promise<boolean> {
  const original = { getReport: api.getReport, getSettings: api.getSettings };
  api.getSettings = async () => ({ llm: { enabled: false } });
  let ok = true;
  try {
    for (const measured of [false, true]) {
      api.getReport = async () => ({ id: 'quality-report', capture_id: 'mock-0001',
        capture_name: 'benign-dns.pcap', findings: [],
        quality_overview: measured ? {
          metrics: [{ label: '全量截断比例', value: '0.00%' },
                    { label: '分析范围', value: 'AI 摘要抽样：200 / 300 帧' }],
          notices: ['无法确认双向完整性', '未命中规则不等于网络健康'],
        } : undefined });
      const container = document.createElement('div'); document.body.appendChild(container);
      const root = createRoot(container);
      try {
        root.render(<MemoryRouter initialEntries={['/report?report=quality-report']}><ReportPage /></MemoryRouter>);
        await sleep(250);
        const panel = container.querySelector('[aria-label="抓包质量概览"]');
        const text = panel?.textContent ?? '';
        const pass = text.includes('不等于网络健康') &&
          (measured ? text.includes('0.00%') && text.includes('200 / 300') : text.includes('未记录')) &&
          !container.textContent?.includes('合成测试负样本');
        console.log(`${pass ? '[PASS]' : '[FAIL]'} 抓包质量概览 ${measured ? '实测零值与抽样范围' : '历史缺失与文件名不作健康依据'}`);
        ok = pass && ok;
      } finally { root.unmount(); container.remove(); }
    }
  } finally { Object.assign(api, original); }
  return ok;
}

export async function run(): Promise<boolean> {
  if (globalThis.localStorage.getItem('switching_tests_only') === '1') return runSwitchingTests();
  // 预灌数据:等价于"后端正常返回 JSON 之后"的全局状态
  await useApp.getState().loadCaptures();
  useApp.getState().setCurrent('mock-0001');
  await sleep(300); // 等 refreshMeta(mock 120ms)完成
  useFrames.getState().open('mock-0001', '');
  await sleep(400); // 等第一页 2000 帧加载完成

  let ok = await runSwitchingTests();
  ok = (await testReportCaptureNavigation()) && ok;
  ok = (await testComparisonFlow()) && ok;
  ok = (await testComparisonExports()) && ok;
  ok = (await testDiagnosticPreview()) && ok;
  ok = (await testDiagnosticSaving()) && ok;
  ok = (await testQualityOverview()) && ok;
  ok = (await testReportReadability()) && ok;
  ok = (await testStaleAnalysisResults()) && ok;
  ok = (await testAnalysisRequestsAreExclusive()) && ok;
  ok = (await testAutoStartTargetsNewCapture()) && ok;
  for (const c of CASES) {
    const container = document.createElement('div');
    document.body.appendChild(container);
    try {
      const root = createRoot(container);
      root.render(
        <MemoryRouter initialEntries={[c.path]}>
          <App />
        </MemoryRouter>,
      );
      for (let i = 0; i < 8; i++) await sleep(150); // 等 effects + mock 响应 + 重渲染全部落定
      const html = container.innerHTML;
      if (html.length === 0) {
        console.log(`[FAIL] ${c.name}(${c.path}) root 为空 —— 渲染期异常导致整树卸载`);
        ok = false;
      } else {
        const missing = c.expect.filter((e) => !html.includes(e));
        if (missing.length > 0) {
          console.log(`[FAIL] ${c.name}(${c.path}) 渲染了但缺少内容: ${missing.join(' | ')}`);
          ok = false;
        } else {
          console.log(`[PASS] ${c.name}(${c.path}) innerHTML=${html.length}`);
        }
      }
      } catch (e) {
      console.log(`[FAIL] ${c.name}(${c.path}) 异常:`, e);
      ok = false;
    }
  }
  const boundaryOk = await testBoundary();
  const treeTimeOk = await testTreeShapeAndTime();
  return ok && boundaryOk && treeTimeOk;
}

async function testComparisonFlow(): Promise<boolean> {
  const original = { ...api };
  const pending: { a: string; b: string; done: (v: unknown) => void }[] = [];
  const reports = ['a', 'b', 'c'].map(id => ({ id, capture_id: 'cap-'+id, capture_name: id+'.pcap', created_at: 1, analysis_mode: 'rules', findings: [] }));
  Object.assign(api, { listReports: async () => reports,
    compareReports: (a: string, b: string) => new Promise(done => pending.push({ a, b, done })) });
  const container = document.createElement('div'); document.body.appendChild(container);
  const root = createRoot(container);
  let ok = true;
  try {
    root.render(<MemoryRouter initialEntries={['/comparison?a=a&b=b']}><App /></MemoryRouter>);
    await sleep(180);
    const button = () => Array.from(container.querySelectorAll('button')).find(b => b.textContent === '开始对比');
    if (!button()) return false;
    button()?.click(); await sleep(60);
    ok = pending.length === 1 && pending[0].a === 'a' && pending[0].b === 'b';
    const selector = container.querySelector<HTMLSelectElement>('[aria-label="对照 B"]');
    if (!selector) return false;
    selector.value = 'c'; selector.dispatchEvent(new window.Event('change', { bubbles: true })); await sleep(60);
    const result = (b: string) => ({ a: {...reports[0], quality_overview: {metrics: [], notices: []}}, b: {...reports.find(r=>r.id===b), quality_overview: {metrics: [], notices: []}}, status:'有限可比', quantitative:false, digest:'test', warnings:['限制提示'], counts:{new:1}, groups:[{rule_id:'TEST', category:'new', label:'新出现',a:[],b:[{rule_id:'TEST',title:'ONLY-'+b,tier:'suspect',evidence_frames:[7]}],a_tiers:{},b_tiers:{suspect:1},metrics:[]}] });
    pending[0].done(result('b')); await sleep(80);
    ok = !container.textContent?.includes('ONLY-b') && ok;
    button()?.click(); await sleep(60);
    if (pending.length !== 2) return false;
    pending[1].done(result('c')); await sleep(80);
    ok = !!container.textContent?.includes('ONLY-c') && !!container.querySelector('a[href="/browse?capture=cap-c&frame=7"]') && ok;
    Array.from(container.querySelectorAll('button')).find(b=>b.textContent==='交换 A/B')?.click(); await sleep(60);
    ok = !container.textContent?.includes('ONLY-c') && ok;
    console.log(`${ok ? '[PASS]' : '[FAIL]'} 报告对比选择、过期响应、证据所属捕获与交换清空`);
    return ok;
  } finally { root.unmount(); container.remove(); Object.assign(api, original); }
}

async function testDiagnosticPreview(): Promise<boolean> {
  const original={...api};
  const pending:{logs:boolean; done:(v:unknown)=>void}[]=[];
  Object.assign(api,{previewDiagnosticBundle:(logs:boolean)=>new Promise(done=>pending.push({logs,done}))});
  const container=document.createElement('div');document.body.appendChild(container);
  const root=createRoot(container);
  try {
    root.render(<MemoryRouter initialEntries={['/settings']}><App/></MemoryRouter>);await sleep(250);
    const box=container.querySelector<HTMLInputElement>('[aria-label="包含近期脱敏日志"]');
    const generate=()=>Array.from(container.querySelectorAll('button')).find(b=>b.textContent==='生成预览');
    if(!box||box.checked||!generate()){console.log('[FAIL] 诊断包入口/日志默认状态');return false;}
    generate()?.click();await sleep(60);
    let ok=pending.length===1&&!pending[0].logs;
    box.click();await sleep(60);
    const sample={token:'snapshot',digest:'test',files:[{name:'environment.json',content:'CURRENT_PREVIEW',size:15}],size:150,omissions:{unknown_lines:2}};
    pending[0].done({...sample,files:[{name:'environment.json',content:'STALE_PREVIEW',size:13}]});await sleep(60);
    ok=!container.textContent?.includes('STALE_PREVIEW')&&ok;
    generate()?.click();await sleep(60);
    if(pending.length!==2)return false;
    pending[1].done(sample);await sleep(60);
    ok=!!container.textContent?.includes('CURRENT_PREVIEW')&&pending[1].logs&&ok;
    box.click();await sleep(60);
    const save=Array.from(container.querySelectorAll('button')).find(b=>b.textContent==='保存 ZIP');
    ok=!container.textContent?.includes('CURRENT_PREVIEW')&&(!save||save.disabled)&&ok;
    console.log(`${ok?'[PASS]':'[FAIL]'} 诊断包日志默认关闭、预览内容、切换作废和过期响应`);
    return ok;
  }finally {root.unmount();container.remove();Object.assign(api,original);}
}

async function testDiagnosticSaving(): Promise<boolean> {
  const {default: DiagnosticBundle}=await import('../src/components/DiagnosticBundle');
  const originalPreview=api.previewDiagnosticBundle, originalFetch=globalThis.fetch;
  const originalCreate=URL.createObjectURL, originalRevoke=URL.revokeObjectURL;
  const originalClick=window.HTMLAnchorElement.prototype.click;
  const container=document.createElement('div');document.body.appendChild(container);
  const root=createRoot(container);
  const exports:{body:unknown;done:(response:Response)=>void}[]=[];
  const blobs:Blob[]=[], revoked:string[]=[], downloads:{url:string;name:string}[]=[];
  const snapshot={token:'diagnostic-token',digest:'d'.repeat(64),
    files:[{name:'README.txt',content:'FROZEN_DIAGNOSTIC',size:17}],size:20,omissions:{}};
  let previewRejected=false, unmounted=false;
  api.previewDiagnosticBundle=async()=>{
    if(previewRejected)throw new ApiError('preview rejected',500);
    return snapshot;
  };
  globalThis.fetch=((path:RequestInfo|URL, init?:RequestInit)=>{
    if(path!=='/api/diagnostics/bundle/export'||init?.method!=='POST')throw new Error('unexpected diagnostic request');
    return new Promise<Response>(done=>exports.push({body:JSON.parse(String(init.body)),done}));
  }) as typeof fetch;
  URL.createObjectURL=(blob:Blob)=>{blobs.push(blob);return `blob:diagnostic-${blobs.length}`;};
  URL.revokeObjectURL=(url:string)=>{revoked.push(url);};
  window.HTMLAnchorElement.prototype.click=function(){downloads.push({url:this.href,name:this.download});};
  const button=(label:string)=>Array.from(container.querySelectorAll('button')).find(b=>b.textContent===label);
  const check=(condition:unknown, message:string)=>{if(!condition)throw new Error(message);};
  const generate=async()=>{button('生成预览')?.click();await sleep(60);};
  const startSave=async()=>{
    const before=exports.length;
    check(button('保存 ZIP')&&!button('保存 ZIP')?.disabled,'save should be enabled');
    button('保存 ZIP')?.click();await sleep(30);
    check(exports.length===before+1,'export request missing');
    const request=exports[exports.length-1];
    check(JSON.stringify(request.body)===JSON.stringify({token:'diagnostic-token',digest:'d'.repeat(64)}),'token/digest changed');
    check(button('正在保存…')?.disabled,'duplicate save not disabled');
    return request;
  };
  try {
    root.render(<DiagnosticBundle/>);await sleep(60);
    check(button('保存 ZIP')?.disabled,'save enabled before preview');
    await generate();previewRejected=true;await generate();
    check(button('保存 ZIP')?.disabled&&!container.textContent?.includes('FROZEN_DIAGNOSTIC'),'rejected preview retained old snapshot');
    button('保存 ZIP')?.click();await sleep(30);
    check(exports.length===0,'rejected preview was exported');previewRejected=false;
    for(const status of [409,410,500]) {
      await generate();const request=await startSave();
      request.done(new Response(JSON.stringify({detail:`export ${status}`}),{status,headers:{'Content-Type':'application/json'}}));
      await sleep(60);
      check(container.textContent?.includes(`export ${status}`),'export error missing');
      check(blobs.length===0&&downloads.length===0,'failed response created a download');
      if(status===500) {
        check(!button('保存 ZIP')?.disabled&&container.textContent?.includes('FROZEN_DIAGNOSTIC'),'500 discarded retry snapshot');
        const retry=await startSave();
        check(JSON.stringify(retry.body)===JSON.stringify(request.body),'retry changed snapshot');
        retry.done(new Response('PK frozen diagnostic'));await sleep(60);
        check(blobs.length===1&&await blobs[0].text()==='PK frozen diagnostic','download bytes changed');
        check(downloads.length===1&&downloads[0].name==='报文检查-诊断包.zip','download name missing');
        check(downloads[0].url==='blob:diagnostic-1'&&!document.querySelector('a[download]'),'download anchor leaked');
      } else {
        check(button('保存 ZIP')?.disabled&&!container.textContent?.includes('FROZEN_DIAGNOSTIC'),`${status} kept stale preview`);
        const before=exports.length;button('保存 ZIP')?.click();await sleep(30);
        check(exports.length===before,'invalidated preview exported again');
      }
    }
    // A local Blob/save failure must keep the exact preview available for retry.
    await generate();const beforeFailure=downloads.length;
    const failedSave=await startSave();
    URL.createObjectURL=()=>{throw new Error('synthetic local save failure');};
    failedSave.done(new Response('PK frozen diagnostic'));await sleep(60);
    check(!button('保存 ZIP')?.disabled&&container.textContent?.includes('FROZEN_DIAGNOSTIC'),'local save failure discarded preview');
    check(downloads.length===beforeFailure&&container.textContent?.includes('synthetic local save failure'),'local save failure was hidden');
    URL.createObjectURL=(blob:Blob)=>{blobs.push(blob);return `blob:diagnostic-${blobs.length}`;};
    const retry=await startSave();retry.done(new Response('PK frozen diagnostic'));await sleep(60);
    check(downloads.length===beforeFailure+1,'local save retry failed');
    for(const action of ['toggle','regenerate','unmount']) {
      await generate();const request=await startSave();const before=blobs.length;
      if(action==='toggle') {
        container.querySelector<HTMLInputElement>('[aria-label="包含近期脱敏日志"]')?.click();await sleep(40);
      } else if(action==='regenerate') await generate();
      else {root.unmount();unmounted=true;}
      request.done(new Response('PK stale download'));await sleep(60);
      check(blobs.length===before&&downloads.length===before,`${action} created a stale Blob URL/download`);
    }
    await sleep(1100);
    check(revoked.length===blobs.length&&revoked.includes('blob:diagnostic-1')&&revoked.includes('blob:diagnostic-2'),'Blob URL not released');
    console.log('[PASS] 诊断保存：预览拒绝、409/410 清空、500/本地失败原 token 重试、切换/重生成/卸载拒绝旧下载、Blob 释放');
    return true;
  } catch(error) {
    console.log('[FAIL] 诊断保存回归',error);return false;
  } finally {
    if(!unmounted)root.unmount();container.remove();
    // Let saveBlob's bounded cleanup timers finish before restoring URL hooks.
    await sleep(1100);
    api.previewDiagnosticBundle=originalPreview;globalThis.fetch=originalFetch;
    URL.createObjectURL=originalCreate;URL.revokeObjectURL=originalRevoke;
    window.HTMLAnchorElement.prototype.click=originalClick;
  }
}

async function testComparisonExports(): Promise<boolean> {
  const original={...api}, originalFetch=globalThis.fetch;
  const pending:((value:Response)=>void)[]=[];
  const reports=['a','b'].map(id=>({id,capture_id:'cap-'+id,capture_name:id+'.pcap',analysis_mode:'rules',findings:[]}));
  const result={a:reports[0],b:reports[1],status:'有限可比',warnings:['限制提示'],groups:[],counts:{},digest:'hash'};
  Object.assign(api,{listReports:async()=>reports,compareReports:async()=>result});
  globalThis.fetch=(()=>new Promise<Response>(done=>pending.push(done))) as typeof fetch;
  const container=document.createElement('div');document.body.appendChild(container);const root=createRoot(container);
  const button=(label:string)=>Array.from(container.querySelectorAll('button')).find(b=>b.textContent===label);
  try {
    root.render(<MemoryRouter initialEntries={['/comparison?a=a&b=b']}><App/></MemoryRouter>);await sleep(100);
    button('开始对比')?.click();await sleep(80);button('导出 HTML')?.click();await sleep(50);
    if(pending.length!==1)return false;
    button('开始对比')?.click();await sleep(80);
    pending[0](new Response('old snapshot',{status:200}));await sleep(80);
    let ok=!!button('导出 HTML')&&!button('导出 HTML')?.disabled;
    button('导出 HTML')?.click();await sleep(50);
    if(pending.length!==2){console.log('[FAIL] 重新比较后导出按钮未恢复');return false;}
    pending[1](new Response(JSON.stringify({detail:'报告不存在或已删除，请重新选择。'}),{status:404,headers:{'Content-Type':'application/json'}}));await sleep(80);
    ok=!button('导出 HTML')&&!!container.textContent?.includes('报告不存在')&&ok;
    console.log(`${ok?'[PASS]':'[FAIL]'} 比较导出并发恢复及报告失效清空`);return ok;
  }finally{root.unmount();container.remove();Object.assign(api,original);globalThis.fetch=originalFetch;}
}

async function testReportReadability(): Promise<boolean> {
  const original = {...api};
  const container = document.createElement('div'); document.body.appendChild(container);
  const root = createRoot(container);
  let location = '';
  function Harness() { const loc = useLocation(); location = loc.pathname + loc.search; return <ReportPage/>; }
  Object.assign(api, {getReport: async () => ({id:'readability', capture_id:'capture-A', summary:'TECHNICAL', findings:[
    {rule_id:'S1', tier:'suspect', title:'主要结论', suggestion:'建议核验', evidence_frames:[12],
     kb_ids:['dns'], kb_titles:{dns:'DNS 排查'},
     stats:{duration_sec:null, unknown:42}, display_stats:[{key:'duration_sec',label:'持续时间',value:'未记录'}]},
    {rule_id:'S2',tier:'potential',title:'旧报告',evidence_frames:[],stats:{legacy:null}}
  ]}), listReports:async()=>[]});
  try {
    root.render(<MemoryRouter initialEntries={['/report?report=readability']}><Harness/></MemoryRouter>);
    await sleep(150);
    const cards = container.querySelectorAll('.finding-card');
    const details = cards[0]?.querySelector('details');
    if (!details || details.open) throw Error('统计缺少默认折叠入口');
    const kb = cards[0].querySelector<HTMLDetailsElement>('.knowledge-details');
    if (!kb || kb.open || kb.querySelector('summary')?.textContent !== '知识库（1 篇）'
        || cards[1].querySelector('.knowledge-details')) throw Error('知识库折叠或数量异常');
    kb.querySelector('summary')!.click();
    if (!kb.open || details.open || kb.querySelector('.kb-chip')?.textContent !== 'DNS 排查') throw Error('知识库展开异常');
    kb.querySelector('summary')!.click();
    if (kb.open) throw Error('知识库未收起');
    if (cards[0].querySelector('.finding-evidence')?.closest('details') || cards[0].querySelector('.finding-suggestion')?.closest('details')) throw Error('主要操作被折叠');
    details.querySelector('summary')!.click();
    if (!details.open || !details.textContent?.includes('持续时间') || !details.textContent.includes('unknown') || !details.textContent.includes('42')) throw Error('展示契约丢失');
    details.querySelector('summary')!.click();
    if (details.open || !cards[1].querySelector('details')?.textContent?.includes('未记录')) throw Error('收起或旧数据回退失败');
    (cards[0].querySelector('.frame-chip') as HTMLButtonElement).click(); await sleep(50);
    if (location !== '/browse?capture=capture-A&frame=12') throw Error('证据路由改变');
    console.log('[PASS] 报告详情折叠、展示契约、旧数据和证据路由'); return true;
  } catch (e) {console.log('[FAIL] 报告可读性',e); return false;}
  finally {root.unmount();container.remove();Object.assign(api,original);}
}
