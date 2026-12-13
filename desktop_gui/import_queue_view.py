"""Native batch-import list with selection-specific actions."""
import tkinter as tk
from tkinter import ttk

try:
    from .inspection import BG, PANEL, TEXT, DIM, BLUE, button, text_area, set_text
    from .import_queue import LABELS
except ImportError:
    from inspection import BG, PANEL, TEXT, DIM, BLUE, button, text_area, set_text
    from import_queue import LABELS

MINT = '#55dfac'
WARN = '#ffc270'
ERROR = '#ff9187'


class ImportQueuePane(tk.Frame):
    def __init__(self, parent, choose, toggle_pause, retry, open_capture, diagnose):
        super().__init__(parent, bg=BG)
        self.queue = None
        self.external_busy = False
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        head = tk.Frame(self, bg=BG)
        head.grid(row=0, column=0, sticky='ew', padx=22, pady=(18, 12))
        tk.Label(head, text='导入队列', bg=BG, fg=TEXT, font=('Microsoft YaHei UI', 15, 'bold')).pack(side='left')
        self.open_btn = button(head, '打开报文', lambda: open_capture(self.selected_id()))
        self.open_btn.configure(font=('Microsoft YaHei UI', 10, 'bold'), bd=0, padx=18)
        self.open_btn.pack(side='right')
        self.diagnose_btn = button(head, '去诊断', lambda: diagnose(self.selected_id()))
        self.diagnose_btn.configure(bd=0, disabledforeground='#8894a7')
        self.diagnose_btn.pack(side='right', padx=10)
        self.notice = tk.Label(head, bg=BG, fg=DIM, anchor='e', font=('Microsoft YaHei UI', 10, 'bold'))
        self.notice.pack(side='right', fill='x', expand=True, padx=12)

        bar = tk.Frame(self, bg=BG)
        bar.grid(row=1, column=0, sticky='ew', padx=22, pady=(0, 12))
        self.add_btn = button(bar, '选择文件（可多选）', choose)
        self.pause_btn = button(bar, '暂停后续任务', toggle_pause)
        self.retry_btn = button(bar, '重试选中任务', lambda: retry(self.selected_id()))
        for widget in (self.add_btn, self.pause_btn, self.retry_btn):
            widget.configure(bd=0, disabledforeground='#8894a7', pady=4, font=('Microsoft YaHei UI', 9))
            widget.pack(side='left', padx=(0, 8))

        table = tk.Frame(self, bg=BG)
        table.grid(row=2, column=0, sticky='nsew', padx=22)
        table.grid_columnconfigure(0, weight=1)
        table.grid_rowconfigure(0, weight=1)
        style = ttk.Style(self)
        style.configure('Import.Treeview', background='#191d24', fieldbackground='#191d24', foreground=TEXT,
                        rowheight=max(36, round(self.winfo_fpixels('20p'))), borderwidth=0,
                        font=('Microsoft YaHei UI', 9))
        style.map('Import.Treeview', background=[('selected', '#203757')], foreground=[('selected', '#eef5ff')])
        self.tree = ttk.Treeview(table, columns=('name', 'state', 'frames'), show='headings',
                                 selectmode='browse', style='Import.Treeview', height=3)
        for name, label, width, anchor in (('name', '文件', 350, 'w'), ('state', '状态', 160, 'center'),
                                           ('frames', '已解析帧', 150, 'e')):
            self.tree.heading(name, text=label, anchor=anchor)
            self.tree.column(name, width=width, minwidth=80, stretch=name == 'name', anchor=anchor)
        for state, color in [('ready', MINT), ('failed', ERROR), ('invalid', ERROR), ('uncertain', WARN)]:
            self.tree.tag_configure(state, foreground=color)
        self.tree.grid(row=0, column=0, sticky='nsew')
        scroll = ttk.Scrollbar(table, command=self.tree.yview)
        scroll.grid(row=0, column=1, sticky='ns')
        self.tree.configure(yscrollcommand=scroll.set)
        self.summary = tk.Label(self, bg=BG, fg=DIM, anchor='w', justify='left', font=('Microsoft YaHei UI', 9))
        self.summary.grid(row=3, column=0, sticky='ew', padx=22, pady=10)
        self.summary.bind('<Configure>', lambda e: self.summary.configure(wraplength=max(200, e.width)))
        frame, self.details = text_area(self)
        self.details.configure(height=3, font=('Microsoft YaHei UI', 9), pady=10)
        frame.grid(row=4, column=0, sticky='ew', padx=22, pady=(0, 16))
        self.tree.bind('<<TreeviewSelect>>', lambda e: self._selection())
        self.tree.bind('<Return>', lambda e: self.open_btn.invoke())
        self.tree.bind('<Double-1>', self._double_click)

    def _double_click(self, event):
        item = self.tree.identify_row(event.y)
        if item and self.tree.identify_region(event.x, event.y) == 'cell':
            self.tree.selection_set(item)
            self._selection()
            self.open_btn.invoke()

    def selected_id(self):
        selected = self.tree.selection()
        return selected[0] if selected else None

    def refresh(self, queue, external_busy=False):
        self.queue, self.external_busy = queue, external_busy
        new = []
        for task in queue.tasks:
            state = '解析完成' if task.state == 'ready' else LABELS[task.state]
            values = ('  ' + task.path.name, state, f'{task.frames:,}   ')
            if self.tree.exists(task.id):
                self.tree.item(task.id, values=values, tags=(task.state,))
            else:
                self.tree.insert('', 'end', iid=task.id, values=values, tags=(task.state,))
                new.append(task)
        if new:
            item = next((t for t in new if t.state != 'invalid'), new[0])
            self.tree.selection_set(item.id)
            self.tree.focus(item.id)
            self.tree.see(item.id)
        counts = {state: sum(t.state == state for t in queue.tasks) for state in LABELS}
        text = (f"共 {len(queue.tasks)} 项    已就绪 {counts['ready']}    失败或无效 {counts['failed'] + counts['invalid']}"
                f"    等待 {counts['queued']}    待确认 {counts['uncertain']}")
        if queue.paused:
            text += '    已暂停后续任务'
        if counts['uncertain']:
            text += '    请重试待确认任务，核实后台状态'
        if not queue.tasks:
            text = '选择一个或多个抓包文件，按顺序解析。不会自动诊断或调用 AI。'
        self.summary.configure(text=text)
        self.add_btn.configure(state='disabled' if external_busy or queue.active else 'normal',
                               bg=PANEL if queue.tasks else BLUE, fg='white' if not queue.tasks else TEXT)
        self.pause_btn.configure(text='继续后续任务' if queue.paused else '暂停后续任务',
                                 state='disabled' if external_busy or not (queue.active or counts['queued'] or queue.paused) else 'normal')
        self._selection()

    def _selection(self):
        task = next((t for t in self.queue.tasks if t.id == self.selected_id()), None) if self.queue else None
        blocked = self.external_busy or bool(self.queue and self.queue.active)
        ready = bool(task and task.state == 'ready')
        retry = bool(task and task.state in ('failed', 'invalid', 'uncertain'))
        self.retry_btn.configure(state='normal' if retry and not blocked else 'disabled')
        self.diagnose_btn.configure(state='normal' if ready and not blocked else 'disabled')
        self.open_btn.configure(state='normal' if ready else 'disabled', bg=MINT if ready else PANEL,
                                fg='#072b24', disabledforeground='#8894a7', activebackground='#82ecc5', activeforeground='#072b24',
                                cursor='hand2' if ready else 'arrow')
        if ready:
            self.notice.configure(text=f'解析完成  ·  {task.frames:,} 帧', fg=MINT)
        elif task:
            self.notice.configure(text=LABELS[task.state], fg=ERROR if retry else WARN)
        else:
            self.notice.configure(text='')
        if task:
            hint = '双击或按回车浏览报文。需要生成报告时，请选择「去诊断」。' if ready else task.message
            content = f"{task.path}\n{hint or '正在处理，暂停只影响后续任务。'}\n捕获 ID  {task.capture_id or '尚未确认'}"
        else:
            content = '选中任务后可查看文件路径和处理结果。已导入文件可在「文件管理」中再次打开。'
        if self.details.get('1.0', 'end-1c') != content:
            set_text(self.details, content)
