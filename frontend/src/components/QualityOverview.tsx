import type { Report } from '../api/types';
import './QualityOverview.css';

const unrecorded = {
  metrics: [{ label: '质量统计', value: '未记录' }],
  notices: ['此报告未记录质量概览，请使用当前版本后端重新导入并诊断。',
            '仅凭本次抓包无法确认双向完整性；未命中规则不等于网络健康。'],
};

export default function QualityOverview({ overview }: { overview: Report['quality_overview'] }) {
  const panel = overview ?? unrecorded;
  return (
    <section className="quality-overview" aria-label="抓包质量概览">
      <h3>抓包质量概览</h3>
      <dl>
        {panel.metrics.map(({ label, value }) => (
          <div key={label}><dt>{label}</dt><dd>{value}</dd></div>
        ))}
      </dl>
      <ul>{panel.notices.map((notice) => <li key={notice}>{notice}</li>)}</ul>
    </section>
  );
}
