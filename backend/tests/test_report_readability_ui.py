import tkinter as tk
from test_desktop_workflow import desktop, widgets


def test_report_details_keep_actions_visible(desktop):
    app = desktop
    app.render_report({'id': 'A', 'name': 'trace.pcap'}, {'id': 'R', 'summary': 'TECHNICAL', 'findings': [
        {'rule_id': 'S1', 'tier': 'suspect', 'title': '主要结论', 'suggestion': '建议核验', 'evidence_frames': [12],
         'stats': {'duration_sec': None, 'unknown': 42},
         'display_stats': [{'key': 'duration_sec', 'label': '持续时间', 'value': '未记录'}]}]})
    buttons = [w for w in widgets(app.report_content) if isinstance(w, tk.Button)]
    toggle = next((w for w in buttons if w.cget('text') == '展开统计与技术详情'), None)
    assert toggle is not None, '统计缺少默认折叠入口'
    detail = toggle.master
    assert not detail.body.winfo_manager()
    toggle.invoke()
    assert detail.body.winfo_manager()
    text = '\n'.join(str(w.cget('text')) for w in widgets(detail.body) if 'text' in w.keys())
    assert '持续时间' in text and '未记录' in text and 'unknown' in text and '42' in text
    toggle.invoke()
    assert not detail.body.winfo_manager()
    assert next(w for w in buttons if w.cget('text') == '12').master.master is detail.master


def test_finding_keyboard_and_narrow_layout():
    from desktop_gui.report_view import render_finding, Disclosure
    root = tk.Tk()
    root.geometry('360x700+0+0')
    root.configure(bg='#20242d')
    called = []
    try:
        keyboard = Disclosure(root, '键盘详情'); keyboard.pack(fill='x')
        card = render_finding(root, {'title': '长路径/' + 'segment/' * 30,
            'stats': {'long_value': 'path/' * 60, 'missing': None},
            'suggestion': '建议/' * 30, 'evidence_frames': list(range(100000, 100030))},
            '#aaaaaa', called.append, lambda _: None)
        root.update()
        detail = keyboard
        detail.button.focus_force(); root.update()
        detail.button.event_generate('<Return>'); root.update()
        assert detail.expanded and detail.body.winfo_ismapped()
        detail.button.event_generate('<space>'); root.update()
        assert not detail.expanded and not detail.body.winfo_ismapped()
        frames = [w for w in widgets(card) if isinstance(w, tk.Button) and str(w.cget('text')).isdigit()]
        assert len([w for w in frames if w.winfo_ismapped()]) == 6
        expand = next(w for w in widgets(card) if isinstance(w, tk.Button) and '展开全部' in w['text'])
        expand.invoke()
        root.update()
        frames = [w for w in widgets(card) if isinstance(w, tk.Button) and str(w.cget('text')).isdigit()]
        assert len(frames) == 30 and all(w.winfo_ismapped() for w in frames)
        assert len({w.winfo_y() for w in frames}) > 1
        frames[-1].invoke(); assert called == [100029]
        for w in frames:
            assert w.winfo_x() + w.winfo_width() <= w.master.winfo_width()
        title = next(w for w in widgets(card) if isinstance(w, tk.Label) and str(w.cget('text')).startswith('长路径'))
        narrow_height = title.winfo_height()
        root.geometry('800x700'); root.update()
        assert title.winfo_height() < narrow_height
        assert len({w.winfo_y() for w in frames}) < 10
    finally:
        root.destroy()


def test_report_buttons_status_and_all_evidence(desktop):
    from test_desktop_workflow import drain
    cap = dict(name="office.pcap", id="cap-a", frame_count=1300, status="ready")
    desktop._set_captures([cap])
    desktop._select_capture(cap)
    assert desktop.report_capture_var.get() == "office.pcap（1,300 帧）"
    assert desktop.nav_buttons["captures"]["text"] == "文件管理"
    assert desktop.status.master is desktop.backend_label.master
    desktop.attributes("-alpha", 0)
    desktop.geometry("1000x560")
    desktop.deiconify()
    desktop._set_busy(True)
    desktop.update()
    assert desktop.report_progress.winfo_ismapped()
    desktop._set_busy(False)
    report = dict(id="R", capture_id="cap-a", narrative="done", findings=[
        dict(title="TCP 重传", tier="confirmed", suggestion="请检查链路", evidence_frames=list(range(960, 1010))),
        dict(title="待复核", tier="suspect")])
    desktop.render_report(cap, report)
    desktop.update()
    assert not desktop.report_progress.winfo_ismapped()
    assert desktop.stage_label.winfo_ismapped() and desktop.stage_label["text"] == "诊断完成"
    assert desktop.tier_buttons["potential"]["state"] == "disabled"
    desktop.tier_buttons["suspect"].invoke()
    desktop.update()
    assert desktop.report_scroll.canvas.yview()[0] > 0
    desktop.tier_buttons["confirmed"].invoke()
    desktop.update()
    def find(parent, prefix):
        return next(w for w in widgets(parent) if isinstance(w, tk.Button) and w["text"].startswith(prefix))
    expand = find(desktop.report_content, "展开全部")
    expand.invoke()
    desktop.update()
    frame = find(desktop.report_content, "1009")
    assert frame.winfo_ismapped()
    frame.invoke()
    assert desktop._current_page == "evidence"
    pane = desktop.browse_view
    pane.list_loader.dispatch = lambda run: run()
    paths = []
    def fetch(path):
        paths.append(path)
        return dict(total=1300, offset=1000, frames=[dict(no=1001), dict(no=1009)])
    pane.list_loader.fetch = fetch
    find(desktop.evidence_view, "在报文中定位").invoke()
    drain(pane.list_loader)
    desktop.update()
    assert "/cap-a/frames?" in paths[-1] and "around=1009" in paths[-1]
    assert desktop._current_page == "browse" and pane.row["no"] == 1009
    desktop.nav_buttons["report"].invoke()
    assert desktop.report is report
    expand.invoke()
    desktop.update()
    assert not frame.winfo_ismapped()


def test_no_false_rule_counts_for_ai_or_empty_results(desktop):
    cap = dict(id="C", name="test.pcap")
    desktop.render_report(cap, dict(id="R", findings=[], analysis_mode="ai_direct"))
    assert not desktop.tier_buttons
    desktop.render_report(cap, dict(id="S", findings=[]))
    assert len(desktop.tier_buttons) == 3
    assert all(btn["state"] == "disabled" for btn in desktop.tier_buttons.values())


def test_evidence_page_uses_index_position_not_frame_number():
    from app import db, imports
    from app.api import captures
    cid = imports.create_capture("sample.pcap")
    for no in [1, 5, 23, 40, 71]:
        db.execute("INSERT INTO frames(capture_id,no) VALUES (?,?)", (cid, no))
    page = captures.list_frames(cid, 0, 2, None, around=40)
    assert page["offset"] == 2
    assert [row["no"] for row in page["frames"]] == [23, 40]


def test_duplicate_capture_names_keep_distinct_identity(desktop):
    a = dict(id='A-id', name='trace.pcap', frame_count=100, status='ready')
    b = dict(a, id='B-id')
    desktop._set_captures([a, b])
    label = desktop._capture_label(b)
    assert 'B-id' not in label and label != desktop._capture_label(a)
    assert desktop._capture_by_label(label)['id'] == 'B-id'
    desktop._select_capture(b)
    desktop._set_captures([b, a])
    assert desktop.report_capture_var.get() == label
    desktop._set_captures([b])
    assert desktop.report_capture_var.get() == 'trace.pcap（100 帧）'


def test_related_articles_are_independent_and_collapsed(desktop):
    from desktop_gui.report_view import render_finding
    opened = []
    desktop.attributes('-alpha', 0)
    desktop.deiconify()
    host = tk.Frame(desktop, bg='#14161b')
    host.place(x=0, y=0, width=360)
    finding = dict(title='地址解析', kb_ids=['dns', 'tcp'], kb_titles={'dns': '排查' * 24})
    card = render_finding(host, finding, '', None, opened.append)
    second = render_finding(host, finding, '', None, opened.append)
    empty = render_finding(host, {'title': '无相关文章'}, '', None, opened.append)
    desktop.update()
    def button(parent, text):
        return next(w for w in widgets(parent) if isinstance(w, tk.Button) and w['text'] == text)
    toggle = button(card, '展开知识库（2 篇）')
    link = button(card, '排查' * 24)
    assert not link.winfo_ismapped()
    assert not any('知识库' in w['text'] for w in widgets(empty) if isinstance(w, tk.Button))
    toggle.invoke()
    desktop.update()
    assert toggle['text'] == '收起知识库（2 篇）'
    assert link.winfo_ismapped() and link.winfo_height() > button(card, 'tcp').winfo_height()
    assert not button(second, 'tcp').winfo_ismapped()
    link.invoke()
    button(card, 'tcp').invoke()
    assert opened == ['dns', 'tcp']
    stats = button(card, '展开统计与技术详情')
    stats.invoke()
    toggle.invoke()
    desktop.update()
    assert stats['text'] == '收起统计与技术详情' and not link.winfo_ismapped()


def test_packet_scrollbar_visible_and_draggable(desktop):
    from tkinter import ttk
    desktop.attributes('-alpha', 0)
    desktop.geometry('1200x780')
    desktop.deiconify()
    desktop.show_page('browse')
    tree = desktop.browse_view.tree
    for i in range(500):
        tree.insert('', 'end', values=(i,))
    desktop.update()
    bar = next(w for w in tree.master.winfo_children()
               if isinstance(w, ttk.Scrollbar) and str(w['orient']) == 'vertical')
    style = ttk.Style(tree)
    assert bar.winfo_ismapped() and bar.winfo_width() >= 18
    def luminance(color):
        rgb = [v / 65535 for v in bar.winfo_rgb(color)]
        return sum(weight * (v/12.92 if v <= .04045 else ((v+.055)/1.055)**2.4)
                   for weight, v in zip((.2126, .7152, .0722), rgb))
    def contrast(a, b):
        return (max(a, b) + .05) / (min(a, b) + .05)
    for state in ((), ('active',), ('pressed', 'active')):
        bg, track, arrow = [luminance(style.lookup(bar['style'], key, state))
                            for key in ('background', 'troughcolor', 'arrowcolor')]
        assert contrast(bg, track) >= 3 and contrast(bg, arrow) >= 3
    x = bar.winfo_width() // 2
    thumb = [y for y in range(bar.winfo_height()) if bar.identify(x, y) == 'thumb']
    assert len(thumb) >= 18
    y = thumb[len(thumb)//2]
    bar.event_generate('<ButtonPress-1>', x=x, y=y)
    bar.event_generate('<B1-Motion>', x=x, y=y+40)
    bar.event_generate('<ButtonRelease-1>', x=x, y=y+40)
    desktop.update()
    assert tree.yview()[0] > 0
