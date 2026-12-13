// 浏览页(核心):三窗格 + 过滤器 + 统计 + 流追踪
import { useCallback, useEffect, useState } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router-dom';
import { useFrameLayout } from '../components/FrameLayout';
import FilterBar from '../components/FilterBar';
import FollowStream from '../components/FollowStream';
import FrameInfoPanel from '../components/FrameInfoPanel';
import FrameList from '../components/FrameList';
import ProtocolTree from '../components/ProtocolTree';
import StatsPanel from '../components/StatsPanel';
import { HSplitter, VSplitter } from '../components/Splitter';
import type { FrameRow } from '../api/types';
import { api } from '../api/endpoints';
import { toastApiError } from '../components/toast';
import { useApp } from '../store/appStore';
import { useFrames } from '../store/framesStore';

type RightTab = 'info' | 'stats' | 'follow';

export default function BrowsePage() {
  const [params] = useSearchParams();
  const captureParam = params.get('capture');
  const frameParam = params.get('frame');
  const currentId = useApp((s) => s.currentId);
  const setCurrent = useApp((s) => s.setCurrent);
  const captureId = captureParam ?? currentId;

  useEffect(() => {
    if (captureParam && captureParam !== useApp.getState().currentId) setCurrent(captureParam);
  }, [captureParam, setCurrent]);

  if (!captureId) return (
    <div className="page browse-empty">
      <h2>尚未选择捕获文件</h2>
      <p className="dim">请使用顶部「导入文件」上传 pcap/pcapng，或「路径导入」导入后端本机文件；也可前往 <Link to="/live">实时抓包</Link> 抓取数据后分析。</p>
    </div>
  );
  // 每个文件拥有独立的选择、流追踪、菜单与过滤预检生命周期。
  return <CaptureBrowser key={captureId} captureId={captureId} frameParam={frameParam}/>;
}

function CaptureBrowser({captureId, frameParam}: {captureId: string; frameParam: string | null}) {
  const layout = useFrameLayout();
  const [retrying, setRetrying] = useState(false);
  async function retryImport() {
    setRetrying(true);
    try {
      await api.retryImport(captureId);
      void useApp.getState().loadCaptures();
      await useApp.getState().refreshMeta(captureId);
    } catch (error) {
      toastApiError(error, '无法重试解析');
    } finally {
      setRetrying(false);
    }
  }
  const sourceReport = useLocation().state?.reportId;
  const meta = useApp((s) => s.meta);
  const metaLoading = useApp((s) => s.metaLoading);
  const metaError = useApp((s) => s.metaError);
  const refreshMeta = useApp((s) => s.refreshMeta);
  const cachedCapture = useFrames((s) => s.captureId);

  const [listH, setListH] = useState(() => Math.max(180, Math.round(window.innerHeight * 0.38)));
  const [infoW, setInfoW] = useState(520);
  const [rightTab, setRightTab] = useState<RightTab>('info');
  const [selected, setSelected] = useState<FrameRow | null>(null);
  const [follow, setFollow] = useState<{ stream: number; proto: 'tcp' | 'udp' } | null>(null);
  const [jumpTarget, setJumpTarget] = useState<number | null>(null);
  const [highlightNo, setHighlightNo] = useState<number | null>(null);

  const metaStatus = meta?.status ?? null;

  // 同一文件也可能从另一个证据入口跳转到新的帧号。
  useEffect(() => {
    const no = Number(frameParam);
    setSelected(null);
    setJumpTarget(Number.isSafeInteger(no) && no > 0 ? no : null);
    setHighlightNo(Number.isSafeInteger(no) && no > 0 ? no : null);
  }, [frameParam]);

  // 捕获就绪后打开帧数据(保留当前过滤表达式)
  useEffect(() => {
    if (meta?.id !== captureId || metaLoading || metaStatus !== 'ready') return;
    const st = useFrames.getState();
    if (st.captureId !== captureId) {
      st.open(captureId, st.filter);
    } else if (metaStatus === 'ready' && st.total === 0 && st.pages.size === 0 && st.pending.size === 0 && !st.error) {
      // 捕获从"导入中"变为"就绪":重新加载
      st.open(captureId, st.filter);
    }
  }, [captureId, meta, metaLoading, metaStatus]);

  // 跳转目标:有过滤时先清空(无过滤时帧号即行号),并设置高亮
  useEffect(() => {
    if (jumpTarget == null || cachedCapture !== captureId) return;
    setHighlightNo(jumpTarget);
    const st = useFrames.getState();
    if (st.filter) st.applyFilter('');
  }, [jumpTarget, cachedCapture, captureId]);

  // 高亮帧加载后自动选中,联动协议树
  const version = useFrames((s) => s.version);
  useEffect(() => {
    if (highlightNo == null || cachedCapture !== captureId || useFrames.getState().filter) return;
    const f = useFrames.getState().getFrame(highlightNo - 1);
    if (f) setSelected(f);
  }, [highlightNo, version, cachedCapture, captureId]);

  const handleSelect = useCallback((f: FrameRow) => {
    setSelected(f);
    setHighlightNo(null);
  }, []);

  const handleFollow = useCallback((stream: number, proto: 'tcp' | 'udp') => {
    setFollow({ stream, proto });
    setRightTab('follow');
  }, []);

  const handleApplyFilter = useCallback((expr: string) => {
    useFrames.getState().applyFilter(expr);
  }, []);

  const handleJumpDone = useCallback(() => setJumpTarget(null), []);

  const handleFollowJump = useCallback((no: number) => {
    setJumpTarget(no);
  }, []);

  const closeFollow = useCallback(() => {
    setFollow(null);
    setRightTab('info');
  }, []);

  if (metaError && meta?.id !== captureId) return (
    <div className="page browse-empty" role="alert">
      <p className="err-text">文件加载失败：{metaError}</p>
      <button className="btn" onClick={() => void refreshMeta(captureId)}>重新加载文件</button>
    </div>
  );
  if (meta?.id !== captureId) return <div className="page dim" role="status">正在加载文件…</div>;
  if (metaStatus !== 'ready') return <div className="page" role="status">
    <p>{metaStatus === 'importing' ? '文件仍在导入中。' : `文件导入失败：${meta.error ?? '请重新导入文件。'}`}</p>
    {metaStatus === 'error' && <button className="btn primary" disabled={retrying || metaLoading}
      onClick={() => void retryImport()}>重试解析</button>}{' '}
    <button className="btn" onClick={() => void refreshMeta(captureId)}>重新加载文件</button>
  </div>;
  if (cachedCapture !== captureId) return <div className="page dim" role="status">正在加载报文…</div>;

  return (
    <div className="browse-page">
      {metaError && <div className="load-recovery" role="alert">
        <span className="err-text">文件刷新失败：{metaError}</span>
        <button className="btn small" onClick={() => void refreshMeta(captureId)}>重新加载文件</button>
      </div>}
      <div className="browse-tools">
        {sourceReport && <Link className="btn small" to={'/report?report=' + encodeURIComponent(sourceReport)}>返回诊断报告</Link>}
        <FilterBar />
        {layout.controls}
      </div>
      <div className="browse-main">
        <div className="browse-list-wrap" style={{ height: listH }}>
          <FrameList
            layout={layout}
            firstTs={meta?.first_ts}
            selectedNo={selected?.no ?? null}
            highlightNo={highlightNo}
            onSelect={handleSelect}
            onFollow={handleFollow}
            onApplyFilter={handleApplyFilter}
            jumpTarget={jumpTarget}
            onJumpDone={handleJumpDone}
          />
        </div>
        <HSplitter onDelta={(dy) => setListH((h) => Math.min(Math.max(140, h + dy), window.innerHeight - 320))} />
        <div className="browse-bottom-wrap">
          <div className="pane-tabs">
            <button className={rightTab === 'info' ? 'active' : ''} onClick={() => setRightTab('info')}>
              帧信息
            </button>
            <button className={rightTab === 'stats' ? 'active' : ''} onClick={() => setRightTab('stats')}>
              统计
            </button>
            {follow && (
              <button className={rightTab === 'follow' ? 'active' : ''} onClick={() => setRightTab('follow')}>
                流追踪({follow.stream})
              </button>
            )}
          </div>
          <div className="browse-bottom">
            {rightTab === 'stats' ? (
              // 统计 tab 独占下侧全宽,保证会话表完整可见
              <div className="browse-bottom-full">
                <StatsPanel captureId={captureId} />
              </div>
            ) : (
              <>
                <div className="browse-bottom-left">
                  <ProtocolTree captureId={captureId} frameNo={selected?.no ?? null} />
                </div>
                <VSplitter onDelta={(dx) => setInfoW((w) => Math.min(Math.max(320, w - dx), window.innerWidth - 460))} />
                <div className="browse-bottom-right" style={{ width: infoW }}>
                  <div className="right-body">
                    {rightTab === 'info' && <FrameInfoPanel frame={selected} onFollow={handleFollow} />}
                    {rightTab === 'follow' && follow && (
                      <FollowStream
                        captureId={captureId}
                        stream={follow.stream}
                        proto={follow.proto}
                        onJump={handleFollowJump}
                        onClose={closeFollow}
                      />
                    )}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
