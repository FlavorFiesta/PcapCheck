"""Preview exact sanitized diagnostic files before saving a frozen ZIP."""
import json
import time
import tkinter as tk
from tkinter import filedialog, ttk

try:
    from .atomic_save import atomic_save
    from .inspection import BG, PANEL, TEXT, DIM, LatestRequest, button, text_area, set_text
except ImportError:
    from atomic_save import atomic_save
    from inspection import BG, PANEL, TEXT, DIM, LatestRequest, button, text_area, set_text


class DiagnosticPane(tk.Frame):
    def __init__(self, parent, fetch, download):
        super().__init__(parent, bg=BG)
        self.preview = None
        self.started = 0
        self.elapsed_timer = None
        self.loader = LatestRequest(self, lambda body: fetch('/api/diagnostics/bundle/preview', 'POST', body))
        self.export_loader = LatestRequest(self, lambda body: download('/api/diagnostics/bundle/export', body))
        tk.Label(self, text='脱敏诊断包', bg=BG, fg=TEXT, anchor='w',
                 font=('Microsoft YaHei UI', 13, 'bold')).pack(fill='x', pady=(20, 8))
        self.intro = tk.Label(self, text='用于排查软件自身问题。先预览，再保存到本机；不会自动发送。\n'
            '包含环境、依赖、已保存设置的开关摘要。排除抓包、数据库、完整配置、报告和原始日志。',
            bg=BG, fg=DIM, anchor='w', justify='left', wraplength=850)
        self.intro.pack(fill='x', pady=8)
        self.include_logs = tk.BooleanVar(value=False)
        tk.Checkbutton(self, text='包含近期脱敏日志（仅已知结构事件）', variable=self.include_logs,
                       command=self.invalidate, bg=BG, fg=TEXT, selectcolor=PANEL,
                       activebackground=BG, activeforeground=TEXT).pack(anchor='w', pady=8)
        actions = tk.Frame(self, bg=BG); actions.pack(fill='x', pady=8)
        self.generate_btn = button(actions, '生成预览', self.generate); self.generate_btn.pack(side='left')
        self.save_btn = button(actions, '保存 ZIP', self.save); self.save_btn.pack(side='left', padx=8)
        self.progress = ttk.Progressbar(actions, mode='indeterminate', length=100)
        self.message = tk.Label(self, bg=BG, fg=DIM, anchor='w', justify='left', wraplength=850)
        self.message.pack(fill='x', pady=8)
        body, self.body = text_area(self); body.pack(fill='both', expand=True, pady=(4, 20))
        self.body.configure(height=16)
        self.bind('<Destroy>', self._destroy)
        self.bind('<Configure>', self._resize)
        self.invalidate()

    def _resize(self, event):
        if event.widget is self:
            for label in (self.intro, self.message): label.configure(wraplength=max(200, event.width))

    def _stop_clock(self):
        if self.elapsed_timer is not None:
            self.after_cancel(self.elapsed_timer); self.elapsed_timer = None
        if self.progress.winfo_exists():
            self.progress.stop(); self.progress.pack_forget()

    def _clock(self):
        self.elapsed_timer = None
        if self.loader.waiting:
            self.message.configure(text=f'正在检查本机环境，已用 {int(time.monotonic()-self.started)} 秒…')
            self.elapsed_timer = self.after(1000, self._clock)

    def invalidate(self):
        self.loader.invalidate(); self.export_loader.invalidate(); self.preview = None
        self._stop_clock()
        self.generate_btn.configure(state='normal'); self.save_btn.configure(state='disabled')
        self.message.configure(text='生成预览后，请检查实际文件内容再保存。')
        set_text(self.body, '预览尚未生成。修改包含项后需重新生成。')

    def generate(self):
        if self.loader.waiting: return
        self.invalidate(); self.generate_btn.configure(state='disabled')
        self.started = time.monotonic()
        self.progress.pack(side='left', padx=12); self.progress.start(15)
        self.loader.load({'include_logs': bool(self.include_logs.get())}, self.loaded, self.failed)
        self._clock()

    def loaded(self, preview):
        self._stop_clock(); self.preview = preview
        self.generate_btn.configure(state='normal'); self.save_btn.configure(state='normal')
        self.message.configure(text=f"ZIP 大小：{preview['size']:,} 字节 · {len(preview['files'])} 个文件 · 预览10分钟内有效。分享前请再次检查。")
        lines = ['省略信息：' + json.dumps(preview['omissions'], ensure_ascii=False), '']
        for file in preview['files']:
            lines += [f"{file['name']} · {file['size']:,} 字节", file['content'], '']
        set_text(self.body, '\n'.join(lines))

    def failed(self, error):
        self._stop_clock(); self.generate_btn.configure(state='normal')
        self.message.configure(text='生成失败：' + error + '；请重试。')

    def save(self):
        if not self.preview or self.export_loader.waiting: return
        path = filedialog.asksaveasfilename(parent=self, title='保存诊断包', defaultextension='.zip',
                initialfile='报文检查-诊断包.zip', filetypes=[('ZIP', '*.zip')], confirmoverwrite=True)
        if not path: return
        self.save_btn.configure(state='disabled')
        preview = self.preview
        def saved(data):
            try:
                atomic_save(path, data)
                self.message.configure(text='诊断包已保存到本机；分享前请再次检查。')
            except OSError:
                self.message.configure(text='保存失败，请检查目标目录权限后重试。')
            self.save_btn.configure(state='normal')
        def failed(error):
            # A stale/restarted backend must never silently regenerate content.
            if getattr(error, 'status', None) in (400,409,410,422):
                self.invalidate()
            else:
                self.save_btn.configure(state='normal')
            self.message.configure(text='保存失败：' + error + '；过期后请重新生成预览。')
        self.export_loader.load({'token': preview['token'], 'digest': preview['digest']}, saved, failed)

    def _destroy(self, event):
        if event.widget is self:
            self._stop_clock(); self.loader.close(); self.export_loader.close()
