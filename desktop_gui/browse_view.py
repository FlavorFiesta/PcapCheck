"""Read-only native packet browser backed by the same capture API as the web view."""
from datetime import datetime, timezone
import tkinter as tk
from tkinter import ttk
from urllib.parse import quote, urlencode

try:
    from .inspection import BG, PANEL, TEXT, DIM, BLUE, LatestRequest, button, text_area, set_text
except ImportError:
    from inspection import BG, PANEL, TEXT, DIM, BLUE, LatestRequest, button, text_area, set_text

PRESETS = {
    '全部': '', '重传': 'analysis==retransmission', 'DNS 失败': 'dns==fail',
    'TLS 告警': 'tls==alert', 'HTTP 5xx': 'http==5xx', 'RST': 'flag==rst',
    '零窗口': 'analysis==zero_window', '乱序': 'analysis==out_of_order',
}
PAGE_SIZE = 500
SURFACE = '#1b1e25'
LINE = '#303746'
LINK = '#86b4ff'
MONO = ('Consolas', 9)
UI = ('Microsoft YaHei UI', 9)


def endpoint(row, key, port):
    addr = row.get(key) or '—'
    if row.get(port) is None:
        return addr
    if ':' in addr:
        addr = f'[{addr}]'
    return f'{addr}:{row[port]}'


def anomaly(row):
    flags = {'reset', 'retransmission', 'fast_retransmission', 'spurious_retransmission',
             'out_of_order', 'duplicate_ack', 'zero_window', 'window_full', 'lost_segment',
             'ack_lost_segment', 'malformed', 'capture_truncated'}
    return any(tag in flags or tag.startswith(('tls_alert=', 'http_code=5'))
               or (tag.startswith('dns_rcode=') and tag != 'dns_rcode=0')
               for tag in row.get('analysis') or [])


def transport(row):
    for proto in ('udp', 'tcp'):
        if proto in (row.get('analysis') or []):
            return proto
    proto = (row.get('proto') or '').lower()
    return proto if proto in ('tcp', 'udp') else None


def compact(parent, label, action):
    widget = button(parent, label, action)
    widget.configure(font=UI, bd=0, padx=9, pady=3, cursor='hand2', disabledforeground='#858e9c')
    return widget


PACKET_SCROLL = 'Packet.Vertical.TScrollbar'


def configure_packet_scrollbars(parent, style):
    # Clam uses arrowsize for both the track width and the minimum thumb size.
    size = max(18, min(26, round(parent.winfo_fpixels('11p'))))
    for name in (PACKET_SCROLL, 'Packet.Horizontal.TScrollbar'):
        style.configure(name, arrowsize=size, gripcount=3, troughcolor='#111722',
                        background='#849bb9', arrowcolor='#101927', bordercolor='#27364a',
                        lightcolor='#adc1da', darkcolor='#5e7695')
        style.map(name, lightcolor=[('disabled', '#242d3b')], darkcolor=[('disabled', '#242d3b')],
                  background=[('disabled', '#242d3b'), ('pressed', '#609fff'),
                                    ('active', '#b4d3ff')],
                  arrowcolor=[('disabled', '#8190a5'), ('active', '#06162c')])


def table(parent, columns=()):
    box = tk.Frame(parent, bg=BG)
    box.grid_rowconfigure(0, weight=1)
    box.grid_columnconfigure(0, weight=1)
    tree = ttk.Treeview(box, show='headings' if columns else 'tree', height=3, selectmode='browse',
                        columns=[c[0] for c in columns], style='Packet.Treeview')
    for name, label, width in columns:
        tree.heading(name, text=label, anchor='w')
        tree.column(name, width=width, stretch=name == 'info', minwidth=50)
    tree.grid(row=0, column=0, sticky='nsew')
    for axis in ('x', 'y'):
        scroll = ttk.Scrollbar(box, orient='horizontal' if axis == 'x' else 'vertical',
                               style='Packet.Horizontal.TScrollbar' if axis == 'x' else PACKET_SCROLL,
                               command=getattr(tree, axis + 'view'))
        scroll.grid(row=int(axis == 'x'), column=int(axis == 'y'), sticky='ew' if axis == 'x' else 'ns')
        tree.configure(**{axis + 'scrollcommand': scroll.set})
    return box, tree


class BrowsePane(tk.Frame):
    def __init__(self, parent, fetch, choose, diagnose):
        super().__init__(parent, bg=BG)
        self.list_loader = LatestRequest(self, fetch)
        self.detail_loader = LatestRequest(self, fetch)
        self.extra_loader = LatestRequest(self, fetch)
        self.timer = None
        self.capture = None
        self.choices = []
        self.frames = {}
        self.row = None
        self.offset = 0
        self.expression = ''
        self.busy = False
        self._header(choose, diagnose)
        self._panels()
        self.bind('<Destroy>', self._close)
        self._empty()

    def _header(self, choose, diagnose):
        head = tk.Frame(self, bg=SURFACE)
        head.pack(fill='x')
        self.combo = ttk.Combobox(head, state='readonly', style='Dark.TCombobox', width=12, font=UI)
        self.combo.bind('<<ComboboxSelected>>', lambda e: self.open(self.choices[self.combo.current()]))
        self.combo.pack(side='left', expand=True, fill='x', padx=12, pady=9)
        self.count = tk.Label(head, bg=SURFACE, fg='#68dbad', font=UI)
        self.count.pack(side='left', padx=(0, 12))
        self.refresh_btn = compact(head, '刷新', self.reload)
        self.refresh_btn.pack(side='left')
        self.add_btn = compact(head, '导入文件', choose)
        self.add_btn.pack(side='left', padx=8)
        self.diagnose_btn = compact(head, '去诊断', lambda: diagnose(self.capture))
        self.diagnose_btn.pack(side='left', padx=(0, 12))

        bar = tk.Frame(self, bg=BG)
        bar.pack(fill='x', padx=8, pady=(7, 3))
        self.presets = {}
        for label, expr in PRESETS.items():
            btn = compact(bar, label, lambda value=expr: self.apply(value))
            btn.configure(padx=7)
            btn.pack(side='left', padx=2)
            self.presets[expr] = btn

        query = tk.Frame(self, bg=BG)
        query.pack(fill='x', padx=10, pady=(3, 7))
        self.draft = tk.StringVar()
        self.entry = tk.Entry(query, textvariable=self.draft, bg='#0e1117', fg=TEXT, insertbackground=TEXT,
                              font=MONO, relief='flat', highlightthickness=1, highlightbackground=LINE,
                              highlightcolor=LINK, width=12)
        self.entry.pack(side='left', expand=True, fill='x', ipady=5)
        hint = tk.Label(self.entry, text='按 IP、端口或协议筛选，如 port==443', font=UI,
                        bg='#0e1117', fg='#929eae', anchor='w')
        def show_hint(*_):
            if self.draft.get() or self.focus_get() is self.entry or not self.capture:
                hint.place_forget()
            else:
                hint.place(x=6, rely=0.5, relwidth=0.96, anchor='w')
        hint.bind('<Button-1>', lambda e: self.entry.focus_set())
        self.entry.bind('<FocusIn>', lambda e: hint.place_forget())
        self.entry.bind('<FocusOut>', show_hint)
        self.draft.trace_add('write', show_hint)
        self.entry.bind('<Return>', lambda e: self.apply(self.draft.get()))
        self.entry.bind('<Escape>', lambda e: self.apply(''))
        self.filter_btn = compact(query, '筛选', lambda: self.apply(self.draft.get()))
        self.filter_btn.pack(side='left', padx=(5, 12))
        self.prev = compact(query, '上一页', lambda: self.load(self.offset - PAGE_SIZE))
        self.prev.pack(side='left')
        self.position = tk.Label(query, bg=BG, fg=DIM, font=UI)
        self.position.pack(side='left', padx=8)
        self.next = compact(query, '下一页', lambda: self.load(self.offset + PAGE_SIZE))
        self.next.pack(side='left')

    def _panels(self):
        style = ttk.Style(self)
        configure_packet_scrollbars(self, style)
        style.configure('Packet.Treeview', background=BG, fieldbackground=BG, borderwidth=0, foreground=TEXT,
                        font=MONO, rowheight=max(22, round(self.winfo_fpixels('15p'))))
        style.map('Packet.Treeview', background=[('selected', '#284571')], foreground=[('selected', '#ffffff')])
        split = tk.PanedWindow(self, orient='vertical', bd=0, sashwidth=5, bg=LINE, opaqueresize=True)
        split.pack(fill='both', expand=True)
        cols = [('no', '#', 72), ('ts', '时间 (s)', 130), ('src', '源地址', 216), ('dst', '目的地址', 216),
                ('proto', '协议', 86), ('length', '长度', 70), ('info', 'Info', 220)]
        top, self.tree = table(split, cols)
        self.tree.tag_configure('alert', foreground='#ffc171', background='#2b231d')
        self.tree.bind('<Configure>', self._keep_visible)
        self.tree.tag_configure('stripe', background='#171b22')
        self.tree.bind('<<TreeviewSelect>>', self._selected)
        self.tree.bind('<Double-1>', self._double_click)
        self.tree.bind('<Return>', lambda e: self.follow_current())
        split.add(top, height=300, minsize=100, stretch='always')
        lower = tk.Frame(split, bg=BG)
        split.add(lower, height=260, minsize=135, stretch='always')
        tabs = tk.Frame(lower, bg=SURFACE)
        tabs.pack(fill='x')
        self.tabs = {}
        for key, name, action in [('frame', '帧信息', self.show_frame), ('stats', '协议统计', self.stats)]:
            btn = compact(tabs, name, action)
            btn.pack(side='left', padx=(4, 0), pady=3)
            self.tabs[key] = btn
        self.follow_buttons = {}
        for proto in ('tcp', 'udp'):
            btn = compact(tabs, '追踪 ' + proto.upper() + ' 流', lambda p=proto: self.follow(p))
            btn.pack(side='right', padx=(0, 6))
            self.follow_buttons[proto] = btn
        self.caption = tk.Label(tabs, font=UI, fg=DIM, bg=SURFACE, anchor='w')
        self.caption.pack(side='left', padx=12, expand=True, fill='x')
        content = tk.Frame(lower, bg=BG)
        content.pack(fill='both', expand=True)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(0, weight=1)
        self.frame_panel = tk.PanedWindow(content, orient='horizontal', bd=0, sashwidth=5, bg=LINE)
        self.frame_panel.grid(row=0, column=0, sticky='nsew')
        box, self.fields = table(self.frame_panel)
        self.fields.column('#0', width=1500, stretch=True)
        self.fields.tag_configure('protocol', foreground=LINK)
        self.frame_panel.add(box, width=500, minsize=210, stretch='always')
        box, self.info = text_area(self.frame_panel, scrollbar_style=PACKET_SCROLL)
        self.frame_panel.add(box, width=520, minsize=215, stretch='always')
        self.extra_panel, self.extra = text_area(content, scrollbar_style=PACKET_SCROLL)
        self.extra_panel.grid(row=0, column=0, sticky='nsew')
        for widget in (self.info, self.extra):
            widget.configure(bg=BG, font=MONO, padx=12, pady=8, spacing3=3)
            widget.tag_configure('key', foreground=LINK)
            widget.tag_configure('warning', foreground='#ffbb78')

    def set_busy(self, busy):
        self.busy = busy
        self.add_btn.configure(state='disabled' if busy else 'normal')
        self.diagnose_btn.configure(state='disabled' if busy or not self.capture else 'normal',
                                    bg=PANEL if busy or not self.capture else BLUE, fg='white')

    def set_choices(self, captures):
        self.choices = list(captures)
        self.combo.configure(values=[f"{c.get('name') or c['id']}   ·   {c['id'][:8]}" for c in self.choices])
        if self.capture:
            for i, c in enumerate(self.choices):
                if c['id'] == self.capture['id']:
                    self.combo.set(c.get('name') or c['id'])
                    return
            self._empty()

    def _empty(self):
        self.capture = None
        self.combo.set('选择已解析的文件…')
        self.count.configure(text='')
        self.draft.set('')
        self._reset('')
        set_text(self.info, '从上方选择已解析文件，或点击「导入文件」开始。')
        self.fields.insert('', 'end', text='选择报文后显示协议字段')
        self.set_busy(self.busy)

    def open(self, capture, target=None):
        self.capture = capture
        self.base = '/api/captures/' + quote(str(capture['id']), safe='')
        self.combo.set(capture.get('name') or capture['id'])
        self.count.configure(text=f"已就绪  ·  {capture.get('frame_count', 0):,} 帧")
        self.set_busy(self.busy)
        self.expression = ''
        self.draft.set('')
        offset = (target - 1) // PAGE_SIZE * PAGE_SIZE if target else 0
        self.load(offset, target)

    def apply(self, expression):
        if self.capture:
            self.expression = expression.strip()
            self.draft.set(self.expression)
            self.load(0)

    def reload(self):
        self.load(self.offset, self.target)

    def _reset(self, status):
        self.list_loader.invalidate()
        self._clear_frame()
        self.tree.delete(*self.tree.get_children())
        self.frames.clear()
        self.position.configure(text=status)
        self.prev.configure(state='disabled')
        self.next.configure(state='disabled')
        state = 'normal' if self.capture else 'disabled'
        for btn in (self.refresh_btn, self.filter_btn, self.entry, self.tabs['stats']):
            btn.configure(state=state)
        for value, btn in self.presets.items():
            active = self.capture and value == self.expression
            btn.configure(state=state, bg=BLUE if active else PANEL, fg='white' if active else '#c5cedd')

    def load(self, offset, target=None):
        if not self.capture:
            return
        self.offset = max(0, offset)
        self.target = target
        self._reset(f'定位帧 {target}…' if target else '加载中…')
        query = {'offset': self.offset, 'limit': PAGE_SIZE, 'filter': self.expression}
        if target:
            query['around'] = target
        params = urlencode(query)
        self.list_loader.load(f'{self.base}/frames?{params}', self._loaded, self._failed)

    def _failed(self, error):
        self._clear_frame()
        self.position.configure(text='读取失败')
        set_text(self.info, f'无法加载报文。请检查筛选表达式或原始文件，再点击刷新。\n{error}')

    def _loaded(self, data):
        self.offset = data.get('offset', self.offset)
        total = data.get('total', 0)
        rows = data.get('frames') or []
        if self.target and not any(row['no'] == self.target for row in rows):
            self._failed(f'未找到证据帧 {self.target}，请检查抓包文件或点击「全部」。')
            return
        self.prev.configure(state='normal' if self.offset else 'disabled')
        self.next.configure(state='normal' if self.offset + len(rows) < total else 'disabled')
        if not rows:
            self.position.configure(text='0 帧')
            set_text(self.info, '没有匹配的报文。点击「全部」清除筛选。' if self.expression else '该文件没有报文。')
            return
        self.position.configure(text=f'{self.offset+1:,}–{self.offset+len(rows):,} / {total:,}')
        start = self.capture.get('first_ts')
        for index, row in enumerate(rows):
            iid = str(row['no'])
            self.frames[iid] = row
            ts = row.get('ts')
            time = f'{ts-start:.6f}' if ts is not None and start is not None else str(ts or 0)
            tag = 'alert' if anomaly(row) else ('stripe' if index % 2 else '')
            self.tree.insert('', 'end', iid=iid, tags=(tag,), values=(iid, time, endpoint(row, 'src', 'sport'),
                             endpoint(row, 'dst', 'dport'), row.get('proto') or '—', row.get('length') or 0,
                             row.get('info') or ''))
        first = str(self.target or rows[0]['no'])
        self.target = None
        self.tree.selection_set(first)
        self.tree.focus(first)
        self.tree.see(first)
        self.tree.xview_moveto(0)

    def _clear_frame(self):
        self.row = None
        if self.timer is not None:
            self.after_cancel(self.timer)
            self.timer = None
        self.detail_loader.invalidate()
        self.fields.delete(*self.fields.get_children())
        self.fields.xview_moveto(0)
        set_text(self.info, '')
        for btn in self.follow_buttons.values():
            btn.configure(state='disabled')
        self.show_frame()

    def _keep_visible(self, event):
        if self.row and self.tree.exists(str(self.row['no'])):
            self.tree.see(str(self.row['no']))

    def _selected(self, event=None):
        selected = self.tree.selection()
        row = self.frames.get(selected[0]) if selected else None
        if not row or self.row is row:
            return
        self._clear_frame()
        self.row = row
        self.show_frame()
        proto = transport(row)
        for name, btn in self.follow_buttons.items():
            enabled = row.get('stream') is not None and proto in (None, name)
            btn.configure(state='normal' if enabled else 'disabled', fg=LINK)
        ts = row.get('ts')
        try:
            time = datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M:%S.%f UTC')
        except (OSError, OverflowError, TypeError, ValueError):
            time = '—'
        items = [('帧号', row['no']), ('绝对时间', time), ('协议', row.get('proto')),
                 ('长度', f"{row.get('length', 0)} B"), ('源地址', endpoint(row, 'src', 'sport')),
                 ('目的地址', endpoint(row, 'dst', 'dport')), ('流编号', row.get('stream'))]
        flags = dict.fromkeys(s for s in row.get('analysis') or [] if s not in ('tcp', 'udp', 'capture_length_checked'))
        if flags:
            items.append(('分析标记', '  '.join(flags)))
        for e in row.get('expert') or []:
            if isinstance(e, dict):
                items.append(('Expert', f"{e.get('severity', '')}  {e.get('message', '')}"))
        items.append(('Info', row.get('info')))
        self.info.configure(state='normal', tabs=('52p',))
        for key, value in items:
            self.info.insert('end', key + '\t', 'key')
            self.info.insert('end', ('—' if value is None else str(value)) + '\n',
                             'warning' if key in ('分析标记', 'Expert') else '')
        self.info.configure(state='disabled')
        self.fields.insert('', 'end', text='正在读取协议字段…')
        self.timer = self.after(180, self._detail)

    def _detail(self):
        self.timer = None
        self.detail_loader.load(f"{self.base}/frames/{self.row['no']}/detail", self._fields,
                                lambda err: self._fields({}, f'解码失败，点击刷新重试。{err}'))

    def _fields(self, data, fallback='未返回协议字段'):
        self.fields.delete(*self.fields.get_children())
        def insert(nodes, parent='', depth=0):
            for node in nodes:
                label = str(node.get('label', ''))
                if node.get('value') is not None:
                    label += '  ' + str(node['value'])
                iid = self.fields.insert(parent, 'end', text=label, tags=('protocol',) if not parent else (),
                                         open=not parent and not label.startswith(('Frame ', 'Ethernet ')))
                if depth < 40:
                    insert(node.get('children') or [], iid, depth + 1)
        insert(data.get('tree') or [{'label': fallback}])

    def _tab(self, key, caption):
        self.extra_loader.invalidate()
        self.caption.configure(text=caption)
        for name, btn in self.tabs.items():
            btn.configure(fg=LINK if name == key else DIM, bg='#20324e' if name == key else SURFACE)
        (self.frame_panel if key == 'frame' else self.extra_panel).tkraise()

    def show_frame(self):
        self._tab('frame', f"帧 {self.row['no']}  ·  协议树与原始解码" if self.row else '')

    def stats(self):
        self._tab('stats', '整个抓包文件')
        set_text(self.extra, '正在统计协议…')
        self.extra_loader.load(self.base + '/stats/phs', self._stats_loaded, lambda e: set_text(self.extra, str(e)))

    def _stats_loaded(self, data):
        def lines(nodes, depth=0):
            for node in nodes:
                yield f"{'  '*depth + node['label']:<32} {node['frames']:>12,} 帧    {node['bytes']:>15,} B"
                yield from lines(node.get('children') or [], depth + 1)
        set_text(self.extra, '\n'.join(lines(data.get('protocols') or [])) or '没有协议统计。')

    def _double_click(self, event):
        if self.tree.identify_region(event.x, event.y) == 'cell' and self.tree.identify_row(event.y):
            self._selected()
            self.follow_current()

    def follow_current(self):
        if self.row and transport(self.row):
            self.follow(transport(self.row))

    def follow(self, proto):
        if not self.row or self.row.get('stream') is None or transport(self.row) not in (None, proto):
            return
        stream = self.row['stream']
        self._tab('follow', f'{proto.upper()} 流 {stream}')
        set_text(self.extra, '正在读取会话…')
        self.extra_loader.load(f'{self.base}/follow/{stream}?proto={proto}', self._messages,
                               lambda e: set_text(self.extra, str(e)))

    def _messages(self, data):
        lines = [f"{data.get('client')}  ↔  {data.get('server')}"]
        for msg in data.get('messages') or []:
            direction = '客户端 → 服务端' if msg.get('dir') == 'c2s' else '服务端 → 客户端'
            lines.append(f"帧 {msg['no']}   {direction}   {msg['len']} B\n{msg['data']}")
        set_text(self.extra, '\n\n'.join(lines) if len(lines) > 1 else '此流没有可展示的载荷。')

    def _close(self, event):
        if event.widget is self:
            if self.timer is not None:
                self.after_cancel(self.timer)
            for loader in (self.list_loader, self.detail_loader, self.extra_loader):
                loader.close()
