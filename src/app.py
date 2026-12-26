"""Install/update one user-local app. Only the app files are copied from the package."""
from __future__ import annotations
import contextlib
import io
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import zipfile
import ssl
import http.client
from .portal import OffNet, Problem, Portal, Profile, TITLE, TIMEOUT, clean_url, login
if sys.platform=='win32':
    from . import windows as system
else:
    from . import fedora as system

FILES=('__main__.py','src/__init__.py','src/app.py','src/portal.py','src/ui.py','src/windows.py','src/fedora.py')
NOSECRET='没有可用的本机凭据。请在「校园网设置」中重新填写用户名和密码。'
ENTRY_CHANGED='认证地址或网络已更换。请重新填写用户名和密码，原凭据不会发往新地址。'

def program():
    data=io.BytesIO()
    with contextlib.ExitStack() as stack:
        if Path(__file__).is_file():
            folder=Path(__file__).resolve().parent.parent
            read=lambda name:(folder/name).read_bytes()
        else:
            read=stack.enter_context(zipfile.ZipFile(sys.argv[0])).read
        with zipfile.ZipFile(data,'w',compression=zipfile.ZIP_DEFLATED) as z:
            for name in FILES:
                content=read(name)
                compile(content,name,'exec')
                z.writestr(name,content)
    return data.getvalue()

def atomic(p,data,mode=0o600):
    if isinstance(data,str):
        data=data.encode()
    p.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    fd,name=tempfile.mkstemp(prefix='.portal-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            f.write(data)
            if sys.platform!='win32':
                os.fchmod(f.fileno(),mode)
        os.replace(name,p)
    finally:
        Path(name).unlink(missing_ok=True)

def config():
    if not system.CONFIG.is_file():
        return None
    try:
        c=json.loads(system.CONFIG.read_text(encoding='utf-8'))
        if (not isinstance(c,dict) or c.get('vault') not in system.VAULTS
            or not all(isinstance(c.get(k),str) and c[k] for k in ('ssid','uuid'))):
            raise ValueError
        if c.get('version')!=2:
            c['url']=system.legacy_entry() or ''
            c['legacy']=True
        else:
            c['url']=clean_url(c.get('url',''))
            c.pop('legacy',None)
        return c
    except (OSError,ValueError,TypeError,AttributeError):
        raise Problem('无法读取本机设置。请检查配置文件。') from None

def scope(c):
    return [c['url'],c['uuid'],c['ssid']]

def read_pair(c):
    raw=system.vault_op(c['vault'],'lookup')
    try:
        obj=json.loads(raw or b'null')
        if c.get('legacy') and c['url'] and c['url']==system.legacy_entry():
            pair=obj
        elif isinstance(obj,dict) and obj.get('scope')==scope(c):
            pair=obj['pair']
        else:
            raise Problem(NOSECRET)
        if isinstance(pair,list) and len(pair)==2 and all(isinstance(x,str) and x.strip() for x in pair):
            return pair
    except (ValueError,KeyError,TypeError):
        pass
    raise Problem(NOSECRET)

def save_credentials(c,pair,previous):
    blob=json.dumps({'scope':scope(c),'pair':pair},ensure_ascii=False).encode()
    for kind in ([previous] if previous else system.VAULTS):
        if system.vault_op(kind,'store',blob) is not None:
            if system.vault_op(kind,'lookup')==blob:
                return kind
            break
    raise Problem('无法写入或确认本机密码库，请先解锁。助手不会改为明文保存。')

def install(profile,url,user,password,single,switch,old):
    c=dict(version=2,uuid=profile.uuid,ssid=profile.ssid,url=clean_url(url),single=bool(single),switch=bool(switch))
    pair=None
    if user.strip() and password.strip():
        pair=[user.strip(),password]
    elif user or password or not old:
        raise Problem('请同时填写用户名和密码。')
    elif scope(c)!=scope(old) or not old.get('url'):
        raise Problem(ENTRY_CHANGED)
    elif old.get('legacy'):
        pair=read_pair(old)
    src=program()
    system.check_files()
    system.retire_legacy()
    vault=old.get('vault') if old else None
    c['vault']=save_credentials(c,pair,vault) if pair is not None else vault
    atomic(system.MAIN,src,0o700)
    atomic(system.CONFIG,json.dumps(c,ensure_ascii=False))
    system.shortcuts(atomic)
    return '设置已保存。点「校园网登录」即可开始。\n可用「校园网设置」修改地址、更新密码或卸载。'

def remove(c):
    system.check_files()
    system.retire_legacy()
    if system.vault_op(c['vault'],'clear') is None and system.vault_op(c['vault'],'lookup') is not None:
        raise Problem('请解锁密码库后再卸载。')
    system.remove_shortcuts()
    for f in (system.CONFIG,system.MAIN,system.LIB/'login.lock'):
        f.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        system.LIB.rmdir()
    return '已移除本用户的安装和快捷方式，未切换网络。'

def inspect(profile,url):
    url=clean_url(url)
    link=system.current(profile.uuid,profile.ssid)
    return Portal(link,url,system.current).inspect_page()

def ensure_network(c,progress):
    uid,ssid=c['uuid'],c['ssid']
    try:
        return system.current(uid,ssid)
    except OffNet:
        if not c.get('switch'):
            raise
    progress('正在切换至 '+ssid+'，等待系统分配 IP 地址…')
    system.activate(uid,ssid)
    for _ in range(36 if sys.platform=='win32' else 8):
        time.sleep(0.5)
        try:
            link=system.current(uid,ssid)
        except OffNet:
            continue
        progress('已连接 '+ssid+'，正在核对认证页面…')
        return link
    raise Problem('没有确认连上所选校园 Wi-Fi，未提交用户名和密码。请在系统中检查网络。')

def connect(c,progress):
    if not c or c.get('legacy'):
        raise Problem('请先打开安装程序保存设置。')
    with system.locked():
        link=ensure_network(c,progress)
        return login(Portal(link,c['url'],system.current),c,read_pair,progress)

def repair():
    """Repair only a known, unmodified Fedora login-only installation."""
    if sys.platform!='linux':
        raise Problem('此修复仅适用于已安装的 Fedora 登录版。')
    dest=system.MAIN
    if not dest.is_file() or dest.is_symlink() or dest.parent.is_symlink():
        raise Problem('未找到已安装的登录版，请使用普通安装入口。')
    expected={
        'src/fedora.py':'e6fc78bdef9fb58146143a7d68c6292f76ea2c8227bd1563634083de8c630f76',
        'src/app.py':'fa3ca607b404b427d5d2192aa7bb9d94f78a40cf097f8ce76d9931c2790118ba',
    }
    update=program()
    with zipfile.ZipFile(io.BytesIO(update)) as fresh, zipfile.ZipFile(dest) as installed:
        if sorted(installed.namelist())!=sorted(FILES):
            raise Problem('安装包结构不同，未覆盖。')
        changes=[]
        for name in FILES:
            current=installed.read(name)
            if current!=fresh.read(name):
                if hashlib.sha256(current).hexdigest()!=expected.get(name):
                    raise Problem('检测到其他版本或本地修改，未覆盖。')
                changes.append(name)
    if changes:
        atomic(dest,update,0o700)
    return '修复完成。原设置和密码库均已保留，请重新点击「校园网登录」。'

def message(e):
    if isinstance(e,Problem):
        return str(e)
    if isinstance(e,ssl.SSLError):
        return 'HTTPS 证书或握手验证失败。请核对认证地址，助手没有忽略证书错误。'
    if isinstance(e,(OSError,http.client.HTTPException)):
        return TIMEOUT
    return '操作未完成，请检查本机依赖和校园网设置。错误类型为 '+type(e).__name__

def main(args):
    try:
        system.prepare()
        if args==['--repair']:
            print(repair())
            return 0
        system.check()
        import tkinter
        from . import ui
        if args==['--check']:
            program()
            print('OK: package and local dependencies. No campus login attempted.')
            return 0
        if args not in ([],['login'],['setup'],['--single-device']):
            raise Problem('请通过安装程序或桌面快捷方式启动。')
        return ui.start(config(),args)
    except Exception as e:
        msg=message(e)
        if sys.platform=='win32':
            import ctypes
            ctypes.windll.user32.MessageBoxW(None,msg,TITLE,16)
        else:
            print(msg,file=sys.stderr)
            if args!=['--check']:
                with contextlib.suppress(Exception):
                    system.run(['/usr/bin/kdialog','--title',TITLE,'--sorry',msg],timeout=240)
        return 1
