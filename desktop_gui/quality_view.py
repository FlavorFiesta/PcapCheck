"""Read-only quality summary; consumes the backend's shared display contract."""
import tkinter as tk

try:
    from .inspection import PANEL, TEXT, DIM
except ImportError:
    from inspection import PANEL, TEXT, DIM


def render_quality(parent, panel):
    if not isinstance(panel, dict):
        panel = {
            'metrics': [{'label': '质量统计', 'value': '未记录'}],
            'notices': ['此报告未记录质量概览，请使用当前版本后端重新导入并诊断。',
                        '仅凭本次抓包无法确认双向完整性；未命中规则不等于网络健康。'],
        }
    box = tk.Frame(parent, bg=PANEL)
    box.columnconfigure(1, weight=1)
    tk.Label(box, text='抓包质量概览', bg=PANEL, fg=TEXT,
             font=('Microsoft YaHei UI', 12, 'bold'), anchor='w').grid(
                 row=0, column=0, columnspan=2, sticky='ew', padx=14, pady=(12, 8))
    row = 1
    for metric in panel.get('metrics', []):
        tk.Label(box, text=metric['label'], bg=PANEL, fg=DIM, anchor='nw',
                 font=('Microsoft YaHei UI', 10)).grid(row=row, column=0, sticky='nw', padx=(14, 16), pady=2)
        label = tk.Label(box, text=metric['value'], bg=PANEL, fg=TEXT, anchor='w',
                         justify='left', font=('Microsoft YaHei UI', 10), wraplength=600)
        label.grid(row=row, column=1, sticky='ew', padx=(0, 14), pady=2)
        label.bind('<Configure>', lambda event, target=label: target.configure(wraplength=max(80, event.width)))
        row += 1
    for notice in panel.get('notices', []):
        label = tk.Label(box, text=notice, bg=PANEL, fg=DIM, anchor='w', justify='left',
                         font=('Microsoft YaHei UI', 9), wraplength=760)
        label.grid(row=row, column=0, columnspan=2, sticky='ew', padx=14, pady=(6, 6))
        label.bind('<Configure>', lambda event, target=label: target.configure(wraplength=max(80, event.width)))
        row += 1
    return box
