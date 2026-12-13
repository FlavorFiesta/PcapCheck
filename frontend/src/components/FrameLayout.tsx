import { useEffect, useRef, useState } from 'react';

const labels = ['#', '时间', '源地址', '目的地址', '协议', '长度', 'Info'];
const defaults = {widths:[60, 104, 166, 166, 86, 62, 260], hidden:[] as number[], roomy:false};
const key = 'pcapcheck.frameLayout';

function loadLayout() {
  try {
    const saved = JSON.parse(localStorage.getItem(key) || 'null');
    return {
      widths: defaults.widths.map((w,i) => {
        const value = saved?.widths?.[i];
        return Number.isFinite(value) ? Math.max(48, Math.min(1400, value)) : w;
      }),
      hidden: labels.map((_,i) => i).filter(i => i > 0 && Array.isArray(saved?.hidden) && saved.hidden.includes(i)),
      roomy: saved?.roomy === true,
    };
  } catch { return defaults; }
}

export function useFrameLayout() {
  const [layout, setLayout] = useState(loadLayout);
  const [open, setOpen] = useState(false);
  const drag = useRef<{x:number; width:number} | null>(null);
  useEffect(() => {
    const save = () => {
      try { localStorage.setItem(key, JSON.stringify(layout)); } catch { /* session only */ }
    };
    const timer = window.setTimeout(save, 100);
    return () => { window.clearTimeout(timer); if (!drag.current) save(); };
  }, [layout]);

  function resize(i:number, width:number) {
    setLayout(current => ({...current, widths:current.widths.map((w,j) =>
      i === j ? Math.max(48, Math.min(1400, width)) : w)}));
  }

  const visible = labels.map((_,i) => i).filter(i => !layout.hidden.includes(i));
  const columns = visible.map(i => i === 6 ? 'minmax(' + layout.widths[i] + 'px,1fr)' : layout.widths[i] + 'px');
  return {
    rowHeight: layout.roomy ? 32 : 24,
    hidden: layout.hidden,
    grid: {'--frame-columns': columns.join(' '),
      minWidth: 16 + (visible.length - 1) * 10 + visible.reduce((sum,i) => sum + layout.widths[i], 0)} as React.CSSProperties,
    controls: <>
      <button className="btn small layout-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>列与行距</button>
      {open && <div className="layout-options" role="group" aria-label="报文布局">
        {labels.map((name, i) => i > 0 && <label key={name}>
          <input type="checkbox" aria-label={'显示'+name} checked={!layout.hidden.includes(i)}
            onChange={e => setLayout({...layout, hidden:e.target.checked
              ? layout.hidden.filter(n => n !== i) : [...layout.hidden, i]})}/>{name}
        </label>)}
        {[false,true].map(roomy => <button key={String(roomy)} className="btn small"
          aria-pressed={layout.roomy === roomy} onClick={() => setLayout({...layout, roomy})}>
          {roomy ? '舒适' : '紧凑'}</button>)}
        <button className="btn small" onClick={() => setLayout(defaults)}>恢复默认</button>
      </div>}
    </>,
    header: <div className="frame-grid frame-header">
      {visible.map(i => <span key={i}>{labels[i]}
        <span role="separator" aria-label={labels[i]+'列宽'} aria-orientation="vertical"
          tabIndex={0} aria-valuenow={layout.widths[i]} aria-valuemin={48} aria-valuemax={1400}
          title="拖动调整列宽，双击恢复" className="column-handle"
          onDoubleClick={() => resize(i,defaults.widths[i])}
          onKeyDown={e => {
            if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
            e.preventDefault();
            resize(i,layout.widths[i] + (e.key === 'ArrowRight' ? 10 : -10));
          }}
          onPointerDown={e => {
            drag.current = {x:e.clientX, width:layout.widths[i]};
            e.currentTarget.setPointerCapture(e.pointerId);
          }}
          onPointerMove={e => {
            if (drag.current && e.currentTarget.hasPointerCapture(e.pointerId))
              resize(i,drag.current.width + e.clientX - drag.current.x);
          }}
          onLostPointerCapture={() => { drag.current = null; }}/>
      </span>)}
    </div>,
  };
}
