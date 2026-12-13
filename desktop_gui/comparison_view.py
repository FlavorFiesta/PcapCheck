"""Desktop comparison workspace, backed by the shared comparison service."""
import json
import time
import tkinter as tk
from tkinter import ttk, filedialog

try:
    from .atomic_save import atomic_save
    from .inspection import BG, PANEL, TEXT, DIM, LatestRequest, button, text_area, set_text
except ImportError:
    from atomic_save import atomic_save
    from inspection import BG, PANEL, TEXT, DIM, LatestRequest, button, text_area, set_text


class ComparisonPane(tk.Frame):
    def __init__(self, parent, fetch, download, evidence, back=None):
        super().__init__(parent, bg=BG)
        self.selection = {'a': None, 'b': None}
        self.result = None
        self.fetch, self.download, self.evidence = fetch, download, evidence
        self.loader = LatestRequest(self, lambda args: fetch('/api/comparisons', 'POST', args))
        self.export_loader = LatestRequest(self, lambda args: download('/api/comparisons/export', args))
        head = tk.Frame(self, bg=BG); head.pack(fill='x', padx=24, pady=(20,8))
        tk.Label(head,text='报告对比',bg=BG,fg=TEXT,font=('Microsoft YaHei UI',18,'bold')).pack(side='left')
        if back: button(head,'返回历史报告',back).pack(side='right')
        self.labels={}
        for side in ('a','b'):
            label=tk.Label(self,bg=BG,fg=TEXT,anchor='w',justify='left',wraplength=900)
            label.pack(fill='x',padx=24,pady=5); self.labels[side]=label
        actions=tk.Frame(self,bg=BG); actions.pack(fill='x',padx=24,pady=12)
        self.run_btn=button(actions,'开始对比',self.compare); self.run_btn.pack(side='left')
        button(actions,'交换 A/B',self.swap).pack(side='left',padx=8)
        self.exports=[]
        for fmt,label in [('html','导出 HTML'),('md','导出 Markdown')]:
            btn=button(actions,label,lambda f=fmt:self.export(f)); btn.pack(side='left',padx=4); self.exports.append(btn)
        self.message=tk.Label(self,bg=BG,fg=DIM,anchor='w',justify='left',wraplength=900)
        self.message.pack(fill='x',padx=24,pady=8)
        self.filter=tk.StringVar(value='全部规则组')
        self.filter_box=ttk.Combobox(self,textvariable=self.filter,state='readonly',values=['全部规则组','新出现','本次未再命中','持续存在','仅并列查看'])
        self.filter_box.pack(anchor='w',padx=24,pady=8);self.filter_box.bind('<<ComboboxSelected>>',lambda e:self.render())
        content,self.body=text_area(self);content.pack(fill='both',expand=True,padx=24,pady=8)
        self.evidence_items=[]
        foot=tk.Frame(self,bg=BG);foot.pack(fill='x',padx=24,pady=(0,20))
        self.evidence_box=ttk.Combobox(foot,state='readonly',width=65);self.evidence_box.pack(side='left',fill='x',expand=True)
        self.evidence_btn=button(foot,'打开所选证据',self.open_evidence);self.evidence_btn.pack(side='right',padx=8)
        self.bind('<Destroy>',self._destroy)
        self.bind('<Configure>',lambda e:[label.configure(wraplength=max(200,e.width-48)) for label in [*self.labels.values(),self.message]] if e.widget is self else None)
        self.clear()

    def _destroy(self,event):
        if event.widget is self:
            self.loader.close();self.export_loader.close()

    def clear(self):
        self.loader.invalidate(); self.export_loader.invalidate(); self.result=None
        for side,report in self.selection.items():
            text='未选择，请在历史报告中设置'
            if report:
                try: stamp=time.strftime('%Y-%m-%d %H:%M:%S',time.localtime(float(report.get('created_at',0))))
                except (ValueError,TypeError,OverflowError): stamp='时间未记录'
                text=f"{report.get('capture_name') or report.get('capture_id')} · {stamp} · {report.get('analysis_mode') or '未知方式'} · {report['id'][:12]}"
            self.labels[side].configure(text=f"{'基准 A' if side=='a' else '对照 B'}：{text}")
        valid=all(self.selection.values()) and self.selection['a']['id']!=self.selection['b']['id']
        self.run_btn.configure(state='normal' if valid else 'disabled')
        for btn in self.exports:btn.configure(state='disabled')
        self.evidence_items=[];self.evidence_box.set('');self.evidence_box.configure(values=[]);self.evidence_btn.configure(state='disabled')
        self.message.configure(text='差值按 B − A 显示。' if valid else '请选择两个不同报告。')
        set_text(self.body,'选择完成后点击“开始对比”。不会重新分析或调用 AI。')

    def set_side(self,side,report):
        self.selection[side]=report;self.clear()

    def swap(self):
        self.selection['a'],self.selection['b']=self.selection['b'],self.selection['a'];self.clear()

    def compare(self):
        if not all(self.selection.values()) or self.selection['a']['id']==self.selection['b']['id'] or self.loader.waiting:return
        self.clear();self.run_btn.configure(state='disabled');self.message.configure(text='正在读取保存的报告并比较…')
        self.loader.load({f'{s}_id':r['id'] for s,r in self.selection.items()},self.loaded,self.failed)

    def loaded(self,result):
        self.result=result;self.filter.set('全部规则组');self.run_btn.configure(state='normal')
        for btn in self.exports:btn.configure(state='normal')
        self.message.configure(text=result['status']+' · 导出未脱敏，分享前请检查内容。');self.render()

    def failed(self,error):
        self.run_btn.configure(state='normal');self.message.configure(text='比较失败：'+error+'；请重新选择或重试。')

    def render(self):
        if not self.result:return
        result=self.result
        lines=[]
        # The backend formats identities, quality and warnings consistently for exports and desktop.
        for line in result.get('text_lines',[]):
            lines.append(line)
            if line=='分组明细':break
        items=[];groups=[g for g in result['groups'] if self.filter.get()=='全部规则组' or g['label']==self.filter.get()]
        for group in groups:
            lines+=['',f"{group['label']} · {group['rule_id']}"]
            for side in ('a','b'):
                lines.append(f"{side.upper()} 报告记录数：{len(group[side])}；等级分布：{group[side+'_tiers']}")
                for finding in group[side]:
                    lines.append(json.dumps(finding,ensure_ascii=False,indent=2))
                    frames=finding.get('evidence_frames')
                    for no in frames if isinstance(frames,list) else []:
                        if isinstance(no,int) and not isinstance(no,bool) and no>0:
                            identity=result[side]
                            items.append((f"{side.upper()} · {group['rule_id']} · 帧 {no} · {identity.get('capture_name') or identity['capture_id']}", {'id':identity['capture_id'],'name':identity.get('capture_name')},no))
            for m in group['metrics']:
                lines.append(f"{m['label']}：A={m['a']}；B={m['b']}；B−A={m['delta'] if m['delta'] is not None else '不可比较'} {m['unit']}")
        if not groups:lines.append('当前没有规则组；不代表网络健康。')
        set_text(self.body,'\n'.join(lines));self.evidence_items=items
        self.evidence_box.configure(values=[i[0] for i in items]);self.evidence_box.set(items[0][0] if items else '')
        self.evidence_btn.configure(state='normal' if items else 'disabled')

    def open_evidence(self):
        index=self.evidence_box.current()
        if 0<=index<len(self.evidence_items):
            _,capture,no=self.evidence_items[index];self.evidence(capture,no)

    def export(self,format):
        if not self.result or self.export_loader.waiting:return
        path=filedialog.asksaveasfilename(parent=self,title='导出报告对比',defaultextension='.'+format,
                initialfile='报文检查-报告对比.'+format,filetypes=[(format.upper(),'*.'+format)],confirmoverwrite=True)
        if not path:return
        result=self.result
        for btn in self.exports:btn.configure(state='disabled')
        def saved(data):
            try:atomic_save(path,data);self.message.configure(text='报告对比已保存；分享前请检查内容。')
            except OSError:self.message.configure(text='保存失败，请检查目标目录权限后重试。')
            for btn in self.exports:btn.configure(state='normal')
        def failed(error):
            if getattr(error,'status',None) in (400,404,409):
                self.clear()
            else:
                for btn in self.exports:btn.configure(state='normal')
            self.message.configure(text='导出失败：'+error+'；请重新比较或选择报告。')
        self.export_loader.load({'a_id':result['a']['id'],'b_id':result['b']['id'],'digest':result['digest'],'format':format},saved,failed)
