import { NavLink } from 'react-router-dom';
import { version } from '../../package.json';

import { useApp } from '../store/appStore';

const NAV = [
  { to: '/browse', label: '报文浏览' },
  { to: '/report', label: '一键分析' },
  { to: '/history', label: '历史' },
  { to: '/live', label: '实时抓包' },
  { to: '/kb', label: '知识库' },
  { to: '/settings', label: '设置' },
];

export default function Sidebar() {
  const currentId = useApp(s => s.currentId);
  const meta = useApp(s => s.meta);
  return (
    <nav className="sidebar">
      <div className="brand">
        报文检查
      </div>
      {NAV.map((n) => (
        <NavLink key={n.to} to={currentId && (n.to === '/browse' || (n.to === '/report' && meta?.status === 'ready'))
            ? n.to + '?capture=' + encodeURIComponent(currentId) : n.to} className={({ isActive }) => `nav-item${isActive ? ' active' : ''}`}>
          {n.label}
        </NavLink>
      ))}
      <div className="sidebar-foot">报文检查 v{version}</div>
    </nav>
  );
}
