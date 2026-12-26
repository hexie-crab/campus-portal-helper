"""Shared first-run setup and one-click sign-in window."""
import tkinter as tk
from tkinter import ttk, messagebox
import queue
import sys
import threading
from . import app
from .portal import TITLE,Problem,Profile,clean_url
system=app.system

def start(old,args):
    root=tk.Tk()
    root.title(TITLE)
    root.resizable(False,False)
    root.configure(bg='#f5f7fa')
    style=ttk.Style(root)
    style.theme_use('clam')
    font='Microsoft YaHei UI' if sys.platform=='win32' else 'Noto Sans CJK SC'
    root.option_add('*Font',(font,10))
    style.configure('.',font=(font,10),background='#f5f7fa',foreground='#192e46')
    style.configure('TButton',padding=(12,7),background='#e3eaf1',borderwidth=1)
    style.configure('Go.TButton',background='#09665c',foreground='white')
    style.map('Go.TButton',background=[('disabled','#7a9e9b'),('active','#074e48')])
    style.configure('TEntry',padding=7,fieldbackground='white')
    style.configure('TCombobox',padding=6)
    frame=ttk.Frame(root,padding=(23,18))
    frame.pack(fill='both',expand=True)
    status=tk.StringVar()
    items=[]
    busy=False
    def label(text,row,*,big=False,span=3,col=0):
        w=ttk.Label(frame,text=text,font=(font,15,'bold') if big else (font,10),
            foreground='#17324b' if big else '#43576c',wraplength=514,justify='left')
        w.grid(row=row,column=col,columnspan=span,sticky='w',pady=(2,6))
        return w
    def state_line(row):
        ttk.Label(frame,textvariable=status,foreground='#0a675f',wraplength=510,
            justify='left').grid(row=row,column=0,columnspan=3,pady=6,sticky='w')
    def button(name,fn,row,col,accent=False):
        b=ttk.Button(frame,text=name,command=fn,style='Go.TButton' if accent else 'TButton')
        b.grid(row=row,column=col,padx=(4,0),pady=4,sticky='e')
        items.append(b)
        return b
    def run(fn,done):
        nonlocal busy
        if busy:return
        busy=True
        for item in items:item.state(['disabled'])
        channel=queue.Queue()
        def work():
            try:
                result=fn(lambda text:channel.put(('progress',text)))
                channel.put(('ok',result))
            except Exception as e:
                channel.put(('err',app.message(e)))
        def poll():
            nonlocal busy
            try:kind,msg=channel.get_nowait()
            except queue.Empty:
                root.after(80,poll)
                return
            if kind=='progress':
                status.set(msg)
                root.after(60,poll)
                return
            busy=False
            for item in items:item.state(['!disabled'])
            status.set(msg)
            if kind=='ok':
                done(msg)
            elif args==['login']:
                messagebox.showwarning(TITLE,msg,parent=root)
                root.destroy()
        threading.Thread(target=work,daemon=True).start()
        root.after(80,poll)
    def close():
        if not busy:
            root.destroy()
    root.protocol('WM_DELETE_WINDOW',close)
    if args==['login']:
        label('校园网登录',0,big=True)
        status.set('正在核对 Wi-Fi、认证页面和外网连接…')
        state_line(1)
        root.minsize(380,105)
        root.after(10,lambda:run(lambda feedback:app.connect(old,feedback),
                             lambda msg:root.after(2700,root.destroy)))
        root.mainloop()
        return 0
    root.title('校园网设置' if old else '安装校园宽带助手')
    label('校园网设置' if old else '连接校园网',0,big=True)
    label('填写校园网认证网页上的用户名和密码。Wi-Fi 连接由系统管理。',1)
    if old and old.get('legacy'):
        label('保存升级后将停用旧版关机服务，移除旧的下线入口。',2)
    label('Wi-Fi',3,span=1)
    wifi=ttk.Combobox(frame,width=33,state='readonly')
    wifi.grid(row=3,column=1,sticky='ew',padx=(4,6),pady=5)
    items.append(wifi)
    choices=[]
    def refresh():
        try:
            choices[:]=system.profiles()
            status.set('' if choices else '请先连上加密的校园 Wi-Fi，再点刷新。')
        except Exception as e:
            choices.clear()
            status.set(app.message(e))
        if old and not any(p.uuid==old['uuid'] and p.ssid==old['ssid'] for p in choices):
            choices.append(Profile(old['uuid'],old['ssid'],old['ssid']+'（已保存）',False))
        wifi['values']=['选择自己的校园 Wi-Fi']+[x.label for x in choices]
        wifi.current(next((i for i,p in enumerate(choices,1) if old and
                    p.uuid==old['uuid'] and p.ssid==old['ssid']),0))
    button('刷新',refresh,3,2)
    def field(row,title,hidden=False):
        label(title,row,span=1)
        box=ttk.Entry(frame,width=40,show='•' if hidden else '')
        box.grid(row=row,column=1,columnspan=2,sticky='ew',padx=(4,0),pady=5)
        items.append(box)
        return box
    url=field(4,'认证页地址')
    if old:url.insert(0,old.get('url',''))
    label('例如 https://portal.example.edu/web。请核对学校地址，去掉问号后的临时参数。',5)
    user=field(6,'用户名')
    pw=field(7,'密码',True)
    if old:
        label('地址和 Wi-Fi 没变时，两栏都留空即可沿用已保存的凭据。',8)
    else:
        label('凭据保存在本机系统密码库。HTTP 页面传输未加密。',8)
    single=tk.BooleanVar(value=bool(old.get('single')) if old else args==['--single-device'])
    option=ttk.Checkbutton(frame,text='单设备账号 · 发现旧会话时自动清理并重试一次',variable=single)
    option.grid(row=9,column=0,columnspan=3,sticky='w',pady=(8,2))
    items.append(option)
    switch=tk.BooleanVar(value=bool(old.get('switch',True)) if old else True)
    auto_wifi=ttk.Checkbutton(frame,text='点登录时切换到所选 Wi-Fi，会断开当前手机热点',variable=switch)
    auto_wifi.grid(row=10,column=0,columnspan=3,sticky='w',pady=(3,4))
    items.append(auto_wifi)
    label('清理可能使同一账号的其他设备断网。此程序不在关机时运行。',11)
    state_line(12)
    def choose():
        if not 0<wifi.current()<=len(choices):raise Problem('请选择校园 Wi-Fi。')
        return choices[wifi.current()-1],clean_url(url.get())
    def inspect():
        try:p,u=choose()
        except Problem as e:
            status.set(str(e));return
        status.set('正在检查页面，不提交凭据…')
        run(lambda _:app.inspect(p,u),lambda _:None)
    def finish(msg):
        messagebox.showinfo(TITLE,msg,parent=root)
        root.destroy()
    def save():
        try:p,u=choose()
        except Problem as e:
            status.set(str(e));return
        name=user.get().strip()
        secret=pw.get()
        flag=single.get()
        change=switch.get()
        if not (name and secret.strip()) and not (old and not name and not secret):
            status.set('请填写完整的用户名和密码。');return
        if not old or old.get('url')!=u:
            warn='\n此地址使用 HTTP，传输未加密。' if u.startswith('http:') else ''
            if not messagebox.askokcancel(TITLE,'确认这是学校的认证页？\n'+u+warn,parent=root):
                return
        pw.delete(0,'end')
        status.set('正在保存到本机，若弹出密码库提示请核对后授权。')
        run(lambda _:app.install(p,u,name,secret,flag,change,old),finish)
    def remove():
        if messagebox.askyesno(TITLE,'移除本机助手、快捷方式和保存的凭据？',parent=root):
            run(lambda _:app.remove(old),finish)
    if old:button('卸载',remove,13,0)
    button('检测兼容性',inspect,13,1)
    button('保存升级' if old and old.get('legacy') else ('保存' if old else '保存并安装'),save,13,2,True)
    root.bind('<Return>',lambda e:None if busy else save())
    root.after(70,refresh)
    root.mainloop()
    return 0
