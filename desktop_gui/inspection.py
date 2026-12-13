"""Read-only desktop inspection views; shared request lifecycle and presentation."""
from __future__ import annotations

from queue import Empty, SimpleQueue
import threading
import tkinter as tk
from tkinter import ttk
from urllib.parse import quote

BG, PANEL, TEXT, DIM, BLUE = '#14161b', '#20242d', '#d7dbe3', '#a3aab8', '#2863bf'


def window_size(width, height):
    return min(1500, max(320, width - 80)), min(900, max(300, height - 120))


def frame_filter(no):
    if isinstance(no, bool) or not isinstance(no, int) or no < 1:
        raise ValueError('帧号必须是正整数')
    return f'frame.number == {no}'


def tree_lines(nodes, depth=0):
    lines = []
    for node in nodes:
        if not isinstance(node, dict): continue
        label = str(node.get('label', ''))
        if node.get('value') is not None: label += ': ' + str(node['value'])
        lines.append('  ' * depth + label)
        if depth < 40:
            lines.extend(tree_lines(node.get('children') or [], depth + 1))
    return lines


def filter_articles(articles, query='', protocol='全部协议'):
    query = query.strip().casefold()
    return [a for a in articles if
            (protocol == '全部协议' or protocol in (a.get('protocols') or [])) and
            (not query or query in ' '.join(str(a.get(k, '')) for k in
                ('id', 'title', 'symptoms', 'protocols', 'rule_ids', 'aliases')).casefold())]


class RequestError(str):
    """Backwards-compatible error text carrying the transport's recovery status."""
    def __new__(cls, error):
        value = super().__new__(cls, str(error))
        value.status = getattr(error, 'status', None)
        return value


class LatestRequest:
    """Workers only write to a queue; Tk and callbacks run on the UI thread."""
    def __init__(self, owner, fetch, dispatch=None):
        self.owner, self.fetch = owner, fetch
        self.dispatch = dispatch or (lambda task: threading.Thread(target=task, daemon=True).start())
        self.generation = 0
        self.closed = False
        self.queue = SimpleQueue()
        self.timer = None
        self.waiting = False

    def load(self, path, on_result, on_error):
        if self.closed: return
        self.generation += 1
        generation = self.generation
        self.waiting = True
        def worker():
            try:
                value, error = self.fetch(path), None
            except Exception as exc:
                value, error = None, RequestError(exc)
            self.queue.put((generation, value, error, on_result, on_error))
        self.dispatch(worker)
        if self.timer is None:
            self.timer = self.owner.after(50, self._poll)

    def _poll(self):
        self.timer = None
        if self.closed: return
        while True:
            try: generation, value, error, success, failure = self.queue.get_nowait()
            except Empty: break
            if generation != self.generation: continue
            self.waiting = False
            if error is None: success(value)
            else: failure(error)
        if self.waiting and not self.closed and self.timer is None:
            self.timer = self.owner.after(50, self._poll)

    def invalidate(self):
        self.generation += 1
        self.waiting = False

    def close(self):
        self.closed = True
        self.invalidate()
        if self.timer is not None:
            self.owner.after_cancel(self.timer)
            self.timer = None


def text_area(parent, *, scrollbar_style='Vertical.TScrollbar'):
    frame = tk.Frame(parent, bg=BG)
    text = tk.Text(frame, bg=PANEL, fg=TEXT, insertbackground=TEXT, wrap='word',
                   relief='flat', padx=16, pady=14, font=('Microsoft YaHei UI', 10),
                   state='disabled', width=30, height=10, selectbackground=BLUE)
    scroll = ttk.Scrollbar(frame, command=text.yview, style=scrollbar_style)
    text.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right', fill='y')
    text.pack(fill='both', expand=True)
    return frame, text


def set_text(widget, text):
    widget.configure(state='normal')
    widget.delete('1.0', 'end')
    widget.insert('1.0', text)
    widget.configure(state='disabled')


def button(parent, text, command):
    return tk.Button(parent, text=text, command=command, bg=PANEL, fg=TEXT,
                     activebackground=BLUE, activeforeground='white', relief='flat',
                     padx=12, pady=6, font=('Microsoft YaHei UI', 10))


class DetailPane(tk.Frame):
    def __init__(self, parent, fetch, back, locate):
        super().__init__(parent, bg=BG)
        self.loader = LatestRequest(self, fetch)
        head = tk.Frame(self, bg=BG)
        head.pack(fill='x', padx=24, pady=(20, 10))
        button(head, '返回报告', back).pack(side='left')
        self.locate_btn = button(head, '在报文中定位', lambda: locate(self.capture, self.no))
        self.locate_btn.configure(bg=BLUE, fg='white', cursor='hand2')
        self.locate_btn.pack(side='left', padx=8)
        button(head, '重新加载', self.retry).pack(side='right')
        self.copy_btn = button(head, '复制过滤条件', self.copy_filter)
        self.copy_btn.pack(side='right', padx=8)
        self.title = tk.Label(self, bg=BG, fg=TEXT, font=('Microsoft YaHei UI', 14, 'bold'), anchor='w')
        self.title.pack(fill='x', padx=24, pady=8)
        self.message = tk.Label(self, bg=BG, fg=DIM, anchor='w', justify='left', wraplength=800)
        self.message.pack(fill='x', padx=24, pady=(0, 10))
        frame, self.body = text_area(self)
        frame.pack(fill='both', expand=True, padx=24, pady=(0, 24))
        self.path = None
        self.expression = ''
        self.bind('<Destroy>', lambda e: self.loader.close() if e.widget is self else None)
        self.bind('<Configure>', lambda e: self.message.configure(wraplength=max(200, e.width-48)))

    def open_frame(self, capture, no):
        self.expression = frame_filter(no)
        self.capture, self.no = dict(capture), no
        self.title.configure(text=f"证据帧 {no} · {capture.get('name') or capture['id']}")
        self.path = f"/api/captures/{quote(str(capture['id']), safe='')}/frames/{no}/detail"
        self.retry()

    def retry(self):
        if not self.path: return
        set_text(self.body, '正在加载协议字段…')
        self.message.configure(text=f'过滤条件：{self.expression}；仅查看本地报文，不发送云端。')
        self.loader.load(self.path, self._loaded, self._failed)

    def _loaded(self, data):
        set_text(self.body, '\n'.join(tree_lines(data.get('tree') or [])) or '未返回字段树，请检查原文件是否存在以及 TShark 配置。')

    def _failed(self, error):
        set_text(self.body, f'证据加载失败：{error}\n\n请检查原抓包文件和 TShark 设置，然后点击“重新加载”。')

    def copy_filter(self):
        if self.expression:
            self.clipboard_clear(); self.clipboard_append(self.expression)
            self.message.configure(text=f'已复制：{self.expression}。请在对应抓包的 Wireshark 显示过滤器中粘贴。')


class KnowledgePane(tk.Frame):
    def __init__(self, parent, fetch):
        super().__init__(parent, bg=BG)
        self.list_loader, self.body_loader = LatestRequest(self, fetch), LatestRequest(self, fetch)
        self.articles, self.filtered = [], []
        self.search_timer = None
        self.search_loader = LatestRequest(self, fetch)
        self.article_id = None
        self.query, self.protocol = tk.StringVar(), tk.StringVar(value='全部协议')
        bar = tk.Frame(self, bg=BG); bar.pack(fill='x', pady=(0, 10))
        tk.Label(bar, text='搜索症状、正文或规则号', bg=BG, fg=DIM).pack(side='left')
        tk.Entry(bar, textvariable=self.query, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                 width=24).pack(side='left', padx=8, fill='x', expand=True)
        self.protocol_box = ttk.Combobox(bar, textvariable=self.protocol, state='readonly', width=16,
                                        values=['全部协议'], style='Dark.TCombobox')
        self.protocol_box.pack(side='left')
        button(bar, '刷新文章', self.refresh).pack(side='left', padx=8)
        self.status = tk.Label(self, text='正在加载知识库…', bg=BG, fg=DIM, anchor='w')
        self.status.pack(fill='x', pady=(0, 8))
        content = tk.PanedWindow(self, orient='horizontal', bg=BG, sashwidth=6, bd=0)
        content.pack(fill='both', expand=True)
        sidebar = tk.Frame(content, bg=BG)
        self.listbox = tk.Listbox(sidebar, bg=PANEL, fg=TEXT, selectbackground=BLUE,
                                  font=('Microsoft YaHei UI', 10), relief='flat', width=28,
                                  exportselection=False)
        scroll = ttk.Scrollbar(sidebar, command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right', fill='y'); self.listbox.pack(fill='both', expand=True)
        reader = tk.Frame(content, bg=BG)
        self.title = tk.Label(reader, text='选择一篇文章', bg=BG, fg=TEXT,
                              font=('Microsoft YaHei UI', 13, 'bold'), anchor='w', justify='left')
        self.title.pack(fill='x', padx=10, pady=6)
        button(reader, '重试正文', lambda: self.open_article(self.article_id) if self.article_id else None).pack(anchor='e')
        frame, self.body = text_area(reader); frame.pack(fill='both', expand=True, padx=(8, 0))
        content.add(sidebar, minsize=180); content.add(reader, minsize=260)
        self.listbox.bind('<<ListboxSelect>>', self._selected)
        self.query.trace_add('write', lambda *_: self.apply_filter())
        self.protocol.trace_add('write', lambda *_: self.apply_filter())
        reader.bind('<Configure>', lambda e: self.title.configure(wraplength=max(150, e.width-20)))
        self.bind('<Destroy>', self._destroyed)

    def _destroyed(self, event):
        if event.widget is self:
            self.list_loader.close(); self.body_loader.close()
            self.search_loader.close()
            if self.search_timer is not None:
                self.after_cancel(self.search_timer)

    def refresh(self):
        self.status.configure(text='正在刷新文章…')
        self.list_loader.load('/api/kb/articles', self._articles_loaded,
                              lambda error: self.status.configure(text=f'加载失败：{error}；可点击刷新重试。'))

    def _articles_loaded(self, data):
        self.articles = data.get('articles') or []
        protocols = sorted({str(p) for a in self.articles for p in a.get('protocols', [])})
        self.protocol_box.configure(values=['全部协议'] + protocols)
        if self.protocol.get() not in protocols: self.protocol.set('全部协议')
        self.apply_filter()

    def apply_filter(self):
        if self.search_timer is not None:
            self.after_cancel(self.search_timer)
            self.search_timer = None
        self.search_loader.invalidate()
        query = self.query.get().strip()
        # Show local metadata matches immediately, then replace with ranked full-text hits.
        self._show_results(filter_articles(self.articles, query, self.protocol.get()), preview=bool(query))
        if query:
            self.status.configure(text='正在检索正文…')
            self.search_timer = self.after(180, self._search)
        elif self.articles and not self.article_id:
            self.title.configure(text='选择一篇文章')
            set_text(self.body, '')

    def _search(self):
        self.search_timer = None
        path = '/api/kb/articles?q=' + quote(self.query.get().strip(), safe='')
        self.search_loader.load(path, lambda data: self._show_results(
            filter_articles(data.get('articles') or [], protocol=self.protocol.get())),
            lambda error: self.status.configure(text=f'全文搜索失败，当前仅显示本地匹配。{error}'))

    def _show_results(self, articles, preview=False):
        self.filtered = articles
        self.listbox.delete(0, 'end')
        for i, a in enumerate(self.filtered):
            prefix = '专题' if a.get('kind') == 'topic' else (a.get('rule_ids') or ['说明'])[0].split('_')[0]
            self.listbox.insert('end', f"{prefix}  {a.get('title') or a['id']}")
            if a['id'] == self.article_id:
                self.listbox.selection_set(i)
                self.listbox.see(i)
        self.status.configure(text=f'显示 {len(self.filtered)} / {len(self.articles)} 篇。可按症状、正文或短号（如 R01）搜索。')
        if not preview and (self.query.get().strip() or self.protocol.get() != '全部协议'):
            if not articles:
                self.body_loader.invalidate()
                self.article_id = None
                self.title.configure(text='没有匹配的文章')
                set_text(self.body, '请更换关键词或选择全部协议。')
            elif not self.listbox.curselection():
                self.listbox.selection_set(0)
                self.open_article(articles[0]['id'])

    def _selected(self, _event=None):
        selected = self.listbox.curselection()
        if selected: self.open_article(self.filtered[selected[0]]['id'])

    def open_article(self, article_id):
        self.article_id = article_id
        self.title.configure(text=f'正在加载：{article_id}')
        set_text(self.body, '正在读取本地文章…')
        self.body_loader.load('/api/kb/articles/' + quote(str(article_id), safe=''), self._body_loaded,
            lambda error: set_text(self.body, f'正文加载失败：{error}\n请点击“重试正文”。'))

    def _body_loaded(self, article):
        kind = '人工排查专题' if article.get('kind') == 'topic' else '规则说明'
        status = ' · 待人工审核' if article.get('pending_review') else ''
        self.title.configure(text=f"{article.get('title') or article['id']}  ·  {kind}{status}")
        set_text(self.body, article.get('content') or '文章正文为空。')
