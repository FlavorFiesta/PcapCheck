"""Report-only disclosure and wrapping widgets; no backend dependency."""
import json
import tkinter as tk

BG, TEXT, DIM, ACCENT = '#20242d', '#d7dbe3', '#a3aab8', '#4f8cff'


def wrapped(parent, text, **kwargs):
    label = tk.Label(parent, text=text, bg=parent.cget('bg'), fg=TEXT,
                     anchor='w', justify='left', wraplength=100,
                     font=('Microsoft YaHei UI', 10), **kwargs)
    label.bind('<Configure>', lambda e: label.configure(wraplength=max(1, e.width - 4)))
    return label


class Disclosure(tk.Frame):
    def __init__(self, parent, title, *, controls=None):
        super().__init__(parent, bg=parent.cget('bg'))
        self.title = title
        self.expanded = False
        # Shared controls wrap on narrow cards. Bodies retain the full card width.
        self.button = tk.Button(controls if controls is not None else self,
                                text='展开' + title, command=self.toggle, cursor='hand2',
                                bg=self.cget('bg'), fg=DIM, activebackground=BG,
                                activeforeground=TEXT, relief='flat', anchor='w',
                                takefocus=True, highlightthickness=1, highlightcolor=ACCENT,
                                font=('Microsoft YaHei UI', 10), padx=6, pady=6)
        if controls is None:
            self.button.pack(fill='x')
        self.button.bind('<Return>', self._key_toggle)
        self.button.bind('<space>', self._key_toggle)
        self.body = tk.Frame(self, bg=self.cget('bg'))

    def _key_toggle(self, event):
        self.toggle()
        return 'break'

    def toggle(self):
        self.expanded = not self.expanded
        self.button.configure(text=('收起' if self.expanded else '展开') + self.title)
        if self.expanded:
            self.body.pack(fill='x', pady=(4, 8))
        else:
            self.body.pack_forget()


class Flow(tk.Frame):
    """Wrap buttons using their actual requested sizes."""
    def __init__(self, parent):
        super().__init__(parent, bg=parent.cget('bg'), height=1)
        self.limit = None
        self.bind('<Configure>', self._layout)

    def _layout(self, event):
        x = y = height = 0
        width = max(1, event.width if event else self.winfo_width())
        for index, child in enumerate(self.winfo_children()):
            if self.limit is not None and index >= self.limit and child is not self.toggle_btn:
                child.place_forget()
                continue
            child.configure(wraplength=max(1, width - 20))
            w, h = min(width, child.winfo_reqwidth()), child.winfo_reqheight()
            if x and x + w > width:
                x, y, height = 0, y + height + 6, 0
            child.place(x=x, y=y, width=w, height=h)
            x += w + 6
            height = max(height, h)
        self.configure(height=y + height)


    def fold_after(self, count, total):
        self.limit = count
        more = f'展开全部 {total} 帧'
        def toggle():
            self.limit = None if self.limit else count
            self.toggle_btn.configure(text=more if self.limit else '收起证据')
            self._layout(None)
        self.toggle_btn = tk.Button(self, text=more, command=toggle, bg=BG, fg='#a9caff',
                                    activebackground='#304c75', activeforeground='white',
                                    relief='flat', bd=0, cursor='hand2', padx=6, pady=3)


def display_stats(finding):
    rows = list(finding.get('display_stats') or [])
    known = {row['key'] for row in rows}
    for key, value in (finding.get('stats') or {}).items():
        if key not in known:
            rows.append({'key': key, 'label': key, 'value': '未记录' if value is None else
                         json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)})
    return rows


def render_finding(parent, finding, color, open_evidence, open_article):
    card = tk.Frame(parent, bg='#1b1e25')
    card.pack(fill='x', pady=(0, 10))
    title = wrapped(card, finding.get('title') or '未命名问题')
    title.configure(font=('Microsoft YaHei UI', 12, 'bold'), fg=TEXT)
    title.pack(fill='x', padx=16, pady=(12, 5))
    if finding.get('suggestion'):
        suggestion = wrapped(card, '处置建议  ' + str(finding['suggestion']))
        suggestion.configure(font=('Microsoft YaHei UI', 9))
        suggestion.pack(fill='x', padx=16, pady=(0, 8))
    evidence = finding.get('evidence_frames') or []
    if evidence:
        line = Flow(card)
        line.pack(fill='x', padx=16, pady=4)
        tk.Label(line, text='证据帧', bg=card['bg'], fg=DIM, pady=4)
        for no in evidence:
            tk.Button(line, text=str(no), bg='#202e44', fg='#a9caff', relief='flat', bd=0,
                      takefocus=True, activebackground='#304c75', activeforeground='white',
                      cursor='hand2', font=('Consolas', 9), padx=8, pady=4,
                      command=lambda n=no: open_evidence(n))
        if len(evidence) > 6:
            line.fold_after(7, len(evidence))  # label and six frame numbers
    articles = finding.get('kb_ids') or []
    controls = None
    if articles:
        controls = Flow(card)
        controls.pack(fill='x', padx=14, pady=6)
    details = Disclosure(card, '统计与技术详情', controls=controls)
    details.pack(fill='x', padx=14, pady=0 if articles else 6)
    wrapped(details.body, '规则编号：' + str(finding.get('rule_id') or '未记录')).pack(fill='x')
    rows = display_stats(finding)
    for row in rows:
        wrapped(details.body, row['label']).pack(fill='x', pady=(8, 0))
        if row['key'] != row['label']:
            key = wrapped(details.body, row['key']); key.configure(fg=DIM, font=('Consolas', 9)); key.pack(fill='x')
        wrapped(details.body, row['value'] if row['value'] is not None else '未记录').pack(fill='x', pady=(2, 4))
    if not rows:
        wrapped(details.body, '统计未记录').pack(fill='x')
    if articles:
        knowledge = Disclosure(card, f'知识库（{len(articles)} 篇）', controls=controls)
        knowledge.pack(fill='x', padx=16)
        titles = finding.get('kb_titles') or {}
        for article in articles:
            link = tk.Button(knowledge.body, text=titles.get(article) or article,
                             bg=card['bg'], fg='#a9caff', activebackground=BG,
                             activeforeground=TEXT, relief='flat', bd=0, anchor='w',
                             justify='left', cursor='hand2', padx=6, pady=4,
                             font=('Microsoft YaHei UI', 9), takefocus=True,
                             command=lambda a=article: open_article(a))
            link.pack(fill='x')
            link.bind('<Configure>', lambda e: e.widget.configure(wraplength=max(1, e.width - 20)))
            link.bind('<Return>', lambda e: e.widget.invoke())
    return card
