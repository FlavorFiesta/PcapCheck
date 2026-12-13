import { createRoot } from 'react-dom/client';
import { MemoryRouter, useNavigate } from 'react-router-dom';
import { api } from '../src/api/endpoints';
import type { CaptureMeta, FrameRow } from '../src/api/types';
import { useApp } from '../src/store/appStore';
import { useFrames } from '../src/store/framesStore';
import BrowsePage from '../src/pages/BrowsePage';
import HistoryPage from '../src/pages/HistoryPage';
import ProtocolTree from '../src/components/ProtocolTree';
import FollowStream from '../src/components/FollowStream';
import { useFrameLayout } from '../src/components/FrameLayout';
import FrameList from '../src/components/FrameList';
import FilterBar from '../src/components/FilterBar';
import App from '../src/App';

const tick = () => new Promise<void>(r => setTimeout(r, 20));
async function until(check: () => unknown) {
  for (let i = 0; i < 100; i++) { if (check()) return; await tick(); }
  throw Error('等待界面状态超时');
}
function check(value: unknown, message: string): asserts value { if (!value) throw Error(message); }
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
const capture = (id: string, name = id): CaptureMeta => ({ id, name, status: 'ready', frame_count: 2 });
const frame = (no: number): FrameRow => ({ no, ts: 1, src: 'SOURCE_A', dst: 'TARGET', proto: 'TCP', length: 60, info: 'frame', stream: 7 });
function mount() {
  const container = document.createElement('div'); document.body.appendChild(container);
  const root = createRoot(container);
  return { container, root, close() { root.unmount(); container.remove(); } };
}
function button(container: HTMLElement, text: string) {
  return [...container.querySelectorAll('button')].find(b => b.textContent?.trim() === text);
}

async function metadataRace() {
  const requests: ReturnType<typeof deferred<CaptureMeta>>[] = [];
  api.getCapture = () => { const d = deferred<CaptureMeta>(); requests.push(d); return d.promise; };
  useApp.getState().setCurrent('A');
  useApp.getState().setCurrent('B');
  requests[0].resolve(capture('A')); await tick();
  check(useApp.getState().metaLoading, 'A的旧响应清除了B的加载状态');
  requests[1].resolve(capture('B')); await tick();
  check(useApp.getState().meta?.id === 'B', 'B未载入');
}

async function metadataABA() {
  const requests: ReturnType<typeof deferred<CaptureMeta>>[] = [];
  api.getCapture = () => { const d = deferred<CaptureMeta>(); requests.push(d); return d.promise; };
  useApp.getState().setCurrent('A'); useApp.getState().setCurrent('B'); useApp.getState().setCurrent('A');
  requests[2].resolve(capture('A', 'NEW_A')); await tick();
  requests[0].resolve(capture('A', 'OLD_A')); requests[1].reject(Error('OLD_B')); await tick();
  check(useApp.getState().meta?.name === 'NEW_A', 'A→B→A时旧A覆盖新A');
}

async function metadataPolling() {
  const pending = deferred<CaptureMeta>(); let reads = 0;
  api.getCapture = () => { reads++; return pending.promise; };
  useApp.getState().setCurrent('slow');
  void useApp.getState().refreshMeta(); void useApp.getState().refreshMeta();
  check(reads === 1, '慢请求未完成时轮询重复提交，最新请求策略可能饿死加载');
  pending.resolve(capture('slow')); await tick();
  check(!useApp.getState().metaLoading && useApp.getState().meta?.id === 'slow', '慢请求未能完成');
}

async function captureListRace() {
  const first = deferred<CaptureMeta[]>(); const second = deferred<CaptureMeta[]>(); let reads = 0;
  api.listCaptures = () => ++reads === 1 ? first.promise : second.promise;
  const old = useApp.getState().loadCaptures(); const current = useApp.getState().loadCaptures();
  second.resolve([capture('CURRENT')]); await current;
  first.resolve([capture('OLD')]); await old;
  check(useApp.getState().captures[0]?.id === 'CURRENT', '旧文件列表覆盖更新的列表');
}

async function browseSwitch() {
  api.getCapture = async id => capture(id);
  api.frames = async id => ({ total: 2, frames: [1, 2].map(n => ({ ...frame(n), src: `SOURCE_${id}` })) });
  const reads: string[] = [];
  api.frameDetail = async (id, no) => { reads.push(`${id}:${no}`); return { no, tree: [{label: `TREE_${id}_${no}`}] }; };
  api.follow = async () => ({ client: 'CLIENT_A', server: 'SERVER_A', messages: [] });
  useApp.getState().setCurrent(null);
  useFrames.setState({ captureId: null, filter: '', total: 0, pages: new Map(), pending: new Set(), failed: new Set(), error: null });
  const m = mount(); let nav!: ReturnType<typeof useNavigate>;
  function Harness() { nav = useNavigate(); return <BrowsePage/>; }
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=A&frame=1']}><Harness/></MemoryRouter>);
    await until(() => m.container.querySelector('.frame-info')?.textContent?.includes('SOURCE_A'));
    button(m.container, 'TCP 流')!.click();
    await until(() => m.container.textContent?.includes('CLIENT_A'));
    nav('/browse?capture=B');
    await until(() => useFrames.getState().captureId === 'B'); await tick();
    check(!m.container.textContent?.includes('流追踪(7)'), '切换文件仍保留A的流入口');
    check(!reads.includes('B:1'), '切换到B时用A的选中帧号请求B的字段树');
    check(m.container.querySelector('.frame-info')?.textContent?.includes('未选中帧'), '切换后帧详情没有清空');
    nav('/browse?capture=B&frame=2');
    await until(() => m.container.textContent?.includes('TREE_B_2'));
    check(m.container.querySelector('.frame-info')?.textContent?.includes('SOURCE_B'), '同文件新证据跳转未更新');
  } finally { m.close(); }
}

async function metadataRetry() {
  let reads = 0;
  api.getCapture = async id => { if (++reads === 1) throw Error('META_OFFLINE'); return capture(id); };
  api.frames = async () => ({ total: 0, frames: [] });
  useApp.getState().setCurrent(null);
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=retry']}><BrowsePage/></MemoryRouter>);
    await until(() => reads > 0); await tick(); await tick();
    const retry = button(m.container, '重新加载文件');
    check(retry && m.container.textContent?.includes('META_OFFLINE'), '文件加载失败缺少错误和重试入口');
    retry.focus(); retry.click();
    await until(() => useApp.getState().meta?.id === 'retry');
    check(reads === 2 && !m.container.textContent?.includes('META_OFFLINE'), '重试未恢复');
  } finally { m.close(); }
}

async function backgroundRefresh() {
  const refresh = deferred<CaptureMeta>(); let reads = 0;
  api.getCapture = id => ++reads === 1 ? Promise.resolve(capture(id)) : refresh.promise;
  api.frames = async () => ({total:0,frames:[]});
  useApp.getState().setCurrent(null);
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=background']}><BrowsePage/></MemoryRouter>);
    await until(() => m.container.querySelector('.filter-bar input'));
    const input = m.container.querySelector('input')!;
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')!.set!.call(input, 'unfinished draft');
    input.dispatchEvent(new window.Event('input', { bubbles: true }));
    await tick();
    const request = useApp.getState().refreshMeta(); await tick();
    check(m.container.querySelector('input') === input && input.value === 'unfinished draft', '后台刷新卸载了浏览器并丢失草稿/滚动状态');
    refresh.reject(Error('BACKGROUND_OFFLINE')); await request; await tick();
    check(m.container.querySelector('input') === input && m.container.textContent?.includes('BACKGROUND_OFFLINE'), '刷新失败丢失原页面或没有错误提示');
  } finally { m.close(); }
}

async function clearCurrentCapture() {
  api.getCapture = async id => capture(id);
  api.listCaptures = async () => [capture('clear-A')];
  api.frames = async () => ({total:0,frames:[]});
  useApp.getState().setCurrent(null);
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=clear-A']}><App/></MemoryRouter>);
    await until(() => m.container.querySelector<HTMLSelectElement>('.cap-select')?.value === 'clear-A');
    const select = m.container.querySelector<HTMLSelectElement>('.cap-select')!;
    select.value = ''; select.dispatchEvent(new window.Event('change', {bubbles:true})); await tick(); await tick();
    check(useApp.getState().currentId === null && m.container.textContent?.includes('尚未选择捕获文件'), '清空文件后旧URL又选回原文件');
  } finally { m.close(); }
}

async function historyRetry() {
  let reads = 0;
  api.listCaptures = async () => [];
  api.listReports = async () => { if (++reads === 1) throw Error('HISTORY_OFFLINE'); return [{id:'r', capture_id:'A', capture_name:'已恢复.pcap', findings:[]}]; };
  const m = mount();
  try {
    m.root.render(<MemoryRouter><HistoryPage/></MemoryRouter>);
    await until(() => m.container.textContent?.includes('HISTORY_OFFLINE'));
    const retry = button(m.container, '重新加载报告');
    check(retry, '历史列表失败后无原地重试入口');
    retry.click();
    await until(() => m.container.textContent?.includes('已恢复.pcap'));
    check(!m.container.textContent?.includes('HISTORY_OFFLINE'), '恢复后仍保留加载错误');
    api.deleteReport = async () => { throw Error('DELETE_DENIED'); };
    const originalConfirm = window.confirm; window.confirm = () => true;
    try { button(m.container, '删除')!.click(); await until(() => m.container.textContent?.includes('DELETE_DENIED')); }
    finally { window.confirm = originalConfirm; }
    check(button(m.container, '查看'), '删除失败隐藏了原有报告与查看入口');
  } finally { m.close(); }
}

async function detailRace(failOld: boolean) {
  const one = deferred<unknown>(); const two = deferred<unknown>();
  api.frameDetail = (_id, no) => no === 1 ? one.promise : two.promise;
  const m = mount();
  try {
    m.root.render(<ProtocolTree captureId="A" frameNo={1}/>); await tick();
    m.root.render(<ProtocolTree captureId="A" frameNo={2}/>); await tick();
    two.resolve({no:2,tree:[{label:'CURRENT_TREE'}]}); await until(() => m.container.textContent?.includes('CURRENT_TREE'));
    if (failOld) one.reject(Error('OLD_ERROR')); else one.resolve({no:1,tree:[{label:'OLD_TREE'}]});
    await tick();
    check(m.container.textContent?.includes('CURRENT_TREE') && !m.container.textContent.includes('OLD_'), '旧字段树响应污染当前帧');
  } finally { m.close(); }
}

async function followRace() {
  const one = deferred<Awaited<ReturnType<typeof api.follow>>>();
  const two = deferred<Awaited<ReturnType<typeof api.follow>>>();
  api.follow = (_id, stream) => stream === 1 ? one.promise : two.promise;
  const m = mount(); const onJump = () => {}; const onClose = () => {};
  try {
    m.root.render(<FollowStream captureId="A" stream={1} proto="tcp" onJump={onJump} onClose={onClose}/>); await tick();
    m.root.render(<FollowStream captureId="A" stream={2} proto="tcp" onJump={onJump} onClose={onClose}/>); await tick();
    two.resolve({client:'CURRENT_STREAM',server:'server',messages:[]}); await until(() => m.container.textContent?.includes('CURRENT_STREAM'));
    one.resolve({client:'OLD_STREAM',server:'server',messages:[]}); await tick();
    check(m.container.textContent?.includes('CURRENT_STREAM') && !m.container.textContent.includes('OLD_STREAM'), '旧流响应污染当前流');
  } finally { m.close(); }
}

async function frameRetry() {
  let reads = 0;
  api.frames = async () => { if (++reads === 1) throw Error('FRAME_OFFLINE'); return {total:1,frames:[frame(1)]}; };
  useFrames.getState().open('retry-frames', 'tcp');
  const m = mount();
  try {
    function List() { return <FrameList layout={useFrameLayout()} selectedNo={null} highlightNo={null} jumpTarget={null} onSelect={()=>{}} onFollow={()=>{}} onApplyFilter={()=>{}} onJumpDone={()=>{}}/>; }
    m.root.render(<List/>);
    await until(() => m.container.textContent?.includes('FRAME_OFFLINE'));
    const retry = button(m.container, '重试报文加载');
    check(retry, '分页失败没有原地重试'); retry.click();
    await until(() => useFrames.getState().pages.size === 1);
    check(reads === 2 && useFrames.getState().filter === 'tcp' && !useFrames.getState().error, '重试没有保留过滤条件或清除错误');
  } finally { m.close(); }
}

async function filterRace() {
  const pending = deferred<Awaited<ReturnType<typeof api.compileFilter>>>();
  api.compileFilter = () => pending.promise;
  api.frames = async () => ({total:0,frames:[]});
  useFrames.getState().open('filter-A', 'tcp');
  const m = mount();
  try {
    m.root.render(<FilterBar/>); await until(() => m.container.querySelector('input'));
    m.container.querySelector('input')!.dispatchEvent(new window.KeyboardEvent('keydown', {key:'Enter',bubbles:true}));
    await tick();
    const all = m.container.querySelector('.preset-group button') as HTMLButtonElement;
    all.click(); await tick();
    pending.resolve({tshark_filter:'tcp'}); await tick();
    check(useFrames.getState().filter === '', '旧过滤预检覆盖了更新的预设');
  } finally { m.close(); }
}

async function detailRetry() {
  let reads = 0;
  api.frameDetail = async () => { if (++reads === 1) throw Error('DETAIL_OFFLINE'); return {no:1,tree:[{label:'RECOVERED_TREE'}]}; };
  const m = mount();
  try {
    m.root.render(<ProtocolTree captureId="A" frameNo={1}/>);
    await until(() => m.container.textContent?.includes('DETAIL_OFFLINE'));
    const retry = button(m.container, '重试字段树'); check(retry, '字段树失败无重试'); retry.click();
    await until(() => m.container.textContent?.includes('RECOVERED_TREE'));
    check(reads === 2, '重试重复请求');
  } finally { m.close(); }
}

async function followRetry() {
  let reads = 0;
  api.follow = async () => { if (++reads === 1) throw Error('FOLLOW_OFFLINE'); return {client:'RECOVERED_STREAM',server:'s',messages:[]}; };
  const m = mount();
  try {
    m.root.render(<FollowStream captureId="A" stream={1} proto="tcp" onJump={()=>{}} onClose={()=>{}}/>);
    await until(() => m.container.textContent?.includes('FOLLOW_OFFLINE'));
    const retry = button(m.container, '重试流追踪'); check(retry, '流追踪失败无重试'); retry.click();
    await until(() => m.container.textContent?.includes('RECOVERED_STREAM'));
    check(reads === 2, '重试重复请求');
  } finally { m.close(); }
}

export async function runSwitchingTests(): Promise<boolean> {
  const tests: [string, () => Promise<void>][] = [
    ['历史报告读取失败可重试', reportRecovery], ['中断导入重试', retryImport],
    ['报文布局记忆与列显示', frameLayout], ['无选择刷新捕获列表', listRefresh], ['导入回调不抢占当前文件', importNavigation],
    ['报告与全局文件选择统一', reportSelection], ['DNS 跟踪 UDP 流 0', udpDoubleClick],
    ['元数据旧响应不清除新加载状态', metadataRace], ['元数据A→B→A隔离', metadataABA],
    ['慢元数据请求合并轮询', metadataPolling], ['文件列表乱序响应隔离', captureListRace],
    ['浏览文件切换清理及同文件证据跳转', browseSwitch], ['文件元数据失败原地重试', metadataRetry],
    ['后台刷新保留浏览状态', backgroundRefresh], ['清空当前文件同步路由', clearCurrentCapture],
    ['过滤后远端证据帧跳转', filteredEvidenceJump],
    ['历史列表重试与删除失败保留报告', historyRetry],
    ['字段树旧成功响应隔离', () => detailRace(false)], ['字段树旧错误隔离', () => detailRace(true)], ['流追踪旧响应隔离', followRace],
    ['报文加载原地重试并保留过滤', frameRetry], ['过滤预检旧响应不覆盖新预设', filterRace],
    ['字段树失败恢复', detailRetry], ['流追踪失败恢复', followRetry],
  ];
  let ok = true;
  for (const [name, test] of tests) {
    const original = {...api}; const appState = useApp.getState(); const framesState = useFrames.getState();
    try { await test(); console.log(`[PASS] ${name}`); }
    catch (e) { ok = false; console.error(`[FAIL] ${name}`, e); }
    finally { Object.assign(api, original); useApp.setState(appState); useFrames.setState(framesState); }
  }
  return ok;
}

async function filteredEvidenceJump() {
  api.getCapture = async id => capture(id);
  const pages: number[] = [];
  api.frames = async (_id, offset, _limit, filter) => {
    pages.push(offset);
    return filter ? { total: 3, frames: [frame(1),frame(2),frame(3)] } :
      { total: 6000, frames: Array.from({length:2000}, (_, i) => frame(offset + i + 1)) };
  };
  api.frameDetail = async (_id, no) => ({no, tree:[{label:`TARGET_TREE_${no}`}]});
  useApp.getState().setCurrent(null);
  useFrames.getState().open('remote-evidence', 'tcp');
  const m = mount(); let nav!: ReturnType<typeof useNavigate>;
  function Harness() { nav = useNavigate(); return <BrowsePage/>; }
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=remote-evidence']}><Harness/></MemoryRouter>);
    await until(() => m.container.querySelector('.filter-bar input'));
    nav('/browse?capture=remote-evidence&frame=5000');
    await until(() => m.container.textContent?.includes('TARGET_TREE_5000'));
    check(pages.includes(4000), '目标证据页未加载');
  } finally { m.close(); }
}

async function listRefresh() {
  useApp.getState().setCurrent(null);
  let count = 0;
  api.listCaptures = async () => [capture('file-' + ++count)];
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse']}><App/></MemoryRouter>);
    await until(() => count > 0);
    const before = count;
    button(m.container, '刷新')!.click(); await tick();
    check(count > before, '未选文件时无法刷新列表');
  } finally { m.close(); }
}

async function importNavigation() {
  const pending = deferred<{capture_id: string}>();
  api.uploadCapture = () => pending.promise;
  api.listCaptures = async () => [capture('A'), capture('B')];
  api.getCapture = async id => capture(id);
  api.frames = async () => ({total: 0, frames: []});
  useApp.getState().setCurrent(null);
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse']}><App/></MemoryRouter>);
    await until(() => m.container.querySelector('option[value=B]'));
    const input = m.container.querySelector<HTMLInputElement>('input[type=file]')!;
    Object.defineProperty(input, 'files', {value:[{name:'A'}]});
    input.dispatchEvent(new window.Event('change',{bubbles:true}));
    const select = m.container.querySelector<HTMLSelectElement>('.cap-select')!;
    select.value = 'B'; select.dispatchEvent(new window.Event('change',{bubbles:true}));
    await until(() => useApp.getState().currentId === 'B');
    pending.resolve({capture_id:'A'});
    await until(() => m.container.textContent?.includes('导入完成'));
    check(useApp.getState().currentId === 'B' && m.container.querySelector('.browse-page'), 'A 完成后抢占 B');
  } finally { m.close(); }
}

async function reportSelection() {
  api.listCaptures = async () => [capture('A'), capture('B')];
  api.listReports = async () => [];
  api.getCapture = async id => capture(id);
  useApp.getState().setCurrent('A');
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/report?capture=A']}><App/></MemoryRouter>);
    await until(() => m.container.querySelector('option[value=B]'));
    const selectors = m.container.querySelectorAll<HTMLSelectElement>('select:has(option[value=B])');
    check(selectors.length === 1, '同一页面存在两个文件选择器');
    selectors[0].value = 'B';
    selectors[0].dispatchEvent(new window.Event('change',{bubbles:true}));
    await until(() => useApp.getState().currentId === 'B');
    check(m.container.querySelector('.report-page'), '切换文件退出报告页');
  } finally { m.close(); }
}

async function udpDoubleClick() {
  api.getCapture = async id => capture(id);
  api.frames = async () => ({total: 1, frames: [{...frame(1), proto:'DNS', stream:0, analysis:['udp']}]});
  api.frameDetail = async () => ({tree:[]});
  let followed = '';
  api.follow = async (_,stream,proto) => {
    followed = proto + ':' + stream;
    return {client:'client', server:'server', messages:[]};
  };
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=udp']}><BrowsePage/></MemoryRouter>);
    await until(() => m.container.querySelector('.frame-row[role=button]'));
    m.container.querySelector('.frame-row[role=button]')!.dispatchEvent(new window.MouseEvent('dblclick',{bubbles:true}));
    await until(() => followed);
    check(followed === 'udp:0', '打开了错误会话 ' + followed);
    check(m.container.querySelector('.frame-scroll .frame-header'), '表头与报文不在同一滚动容器');
  } finally { m.close(); }
}

async function frameLayout() {
  api.getCapture = async id => capture(id);
  api.frames = async () => ({total:1,frames:[frame(1)]});
  localStorage.removeItem('pcapcheck.frameLayout');
  async function open() {
    const m = mount();
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=layout']}><BrowsePage/></MemoryRouter>);
    await until(() => m.container.querySelector('.frame-row[role=button]'));
    return m;
  }
  let m = await open();
  try {
    const action = button(m.container,'列与行距');
    check(action, '缺少报文布局入口');
    action.click(); await tick();
    m.container.querySelector<HTMLInputElement>('input[aria-label="显示长度"]')!.click();
    button(m.container, '舒适')!.click(); await until(() => localStorage.getItem('pcapcheck.frameLayout')?.includes('true'));
    m.close(); m = await open();
    check(!m.container.querySelector('.frame-header')?.textContent?.includes('长度'), '列配置未保存');
    check(m.container.querySelector<HTMLElement>('.frame-row')!.offsetHeight > 0 &&
      m.container.querySelector<HTMLElement>('.frame-row')!.style.height === '32px', '行距未保存');
  } finally { m.close(); localStorage.removeItem('pcapcheck.frameLayout'); }
}

async function reportRecovery() {
  let fail = true;
  api.listCaptures = async () => [capture('A')];
  api.listReports = async () => [];
  api.getCapture = async id => capture(id);
  api.getReport = async id => {
    if (fail) throw Error('offline');
    return {id,capture_id:'A',findings:[],summary:'retry ok'};
  };
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/report?report=saved']}><App/></MemoryRouter>);
    await until(() => m.container.textContent?.includes('offline'));
    const retry = button(m.container,'重试加载报告');
    check(retry, '历史报告加载失败后缺少重试');
    fail = false; retry.click();
    await until(() => m.container.textContent?.includes('retry ok'));
    check(useApp.getState().currentId === 'A', '历史报告未同步全局文件');
  } finally { m.close(); }
}

async function retryImport() {
  let ready = false;
  api.getCapture = async id => ready ? capture(id) : {...capture(id),status:'error',error:'interrupted'};
  Object.assign(api, {retryImport: async (id:string) => { ready = id === 'lost'; return {capture_id:id}; }});
  api.frames = async () => ({total:0,frames:[]});
  const m = mount();
  try {
    m.root.render(<MemoryRouter initialEntries={['/browse?capture=lost']}><BrowsePage/></MemoryRouter>);
    await until(() => m.container.textContent?.includes('interrupted'));
    const retry = button(m.container,'重试解析');
    check(retry,'缺少重新解析入口'); retry.click();
    await until(() => m.container.querySelector('.frame-list'));
  } finally { m.close(); }
}
