"""Fedora KDE integration. Legacy shutdown service removal is upgrade-only."""
from __future__ import annotations
import contextlib
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import fcntl
from .portal import Problem, OffNet, Link, Profile, WRONG_NET, TITLE, clean_url

APP = 'campus-portal-kde'
HOME = Path.home()
LIB = HOME / '.local/lib' / APP
CONFIG = LIB / 'config.json'
USER_UNIT = HOME / '.config/systemd/user' / (APP + '.service')
APPS = HOME / '.local/share/applications'
RUNTIME = Path(os.environ.get('XDG_RUNTIME_DIR') or f'/run/user/{os.getuid()}') / APP
STATE = RUNTIME / 'session.json'
EVENT = HOME / '.local/state' / APP / 'last-event'
WALLET_ATTR = ['application', APP, 'purpose', 'campus-login-v1']
MARK = '# campus-portal-kde managed file'

LEGACY_FILE=LIB / 'campus.py'
MAIN=LIB/'campus.pyz'
VAULTS=('secret','kde')
LEGACY_HASH='8d9adb55711883ac0623944bfe5aaf079b98ee71d6950ac979e2ee6d4e9c2c02'

def legacy_entry():
    if not LEGACY_FILE.is_file() or LEGACY_FILE.is_symlink():
        return None
    data=LEGACY_FILE.read_bytes()
    if hashlib.sha256(data).hexdigest()!=LEGACY_HASH:
        return None
    found=re.search(rb"^BASE = '([^']+)'$",data,re.M)
    return clean_url(found[1].decode()+'/web') if found else None

def check():
    import gi
    gi.require_version('NM','1.0')
    from gi.repository import NM
    if not any(Path('/usr/bin/'+x).is_file() for x in ('kwallet-query','secret-tool')):
        raise Problem('需要 secret-tool 或 kwallet-query 才能保存凭据。')

def prepare():
    import resource
    os.umask(0o077)
    with contextlib.suppress(OSError,ValueError):
        resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    if os.geteuid()==0:
        raise Problem('请用自己的桌面账号运行，不要使用 sudo。')

def run(args, *, data=None, timeout=15):
    return sp.run(args, input=data, stdin=sp.DEVNULL if data is None else None,
                  stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=timeout, check=False)

def vault_op(kind,mode,blob=None):
    if kind == 'secret':
        command = ['/usr/bin/secret-tool', mode]
        if mode == 'store':
            command += ['--label=' + TITLE + ' · Portal Web']
        command += WALLET_ATTR
    elif kind == 'kde':
        wallet = 'kdewallet'
        with contextlib.suppress(OSError, sp.TimeoutExpired):
            r = run(['/usr/bin/kreadconfig6','--file','kwalletrc','--group','Wallet',
                     '--key','Default Wallet','--default','kdewallet'], timeout=1)
            w = r.stdout.decode().strip()
            if w and not w.startswith('-'):
                wallet = w
        if mode == 'clear':
            # kwallet-query has no delete command. Erase only this entry's contents.
            mode, blob = 'store', b'{}'
        command = ['/usr/bin/kwallet-query','-f','Passwords',
                   '-r' if mode == 'lookup' else '-w', APP + '-v1', wallet]
    else:
        raise Problem('无法打开本机密码库。')
    try:
        result = run(command, data=blob, timeout=70)
    except (OSError, sp.TimeoutExpired):
        return None
    if result.returncode:
        return None
    return result.stdout.rstrip(b'\r\n')

def nm_client():
    import gi
    gi.require_version('NM','1.0')
    from gi.repository import NM
    try:
        return NM.Client.new(None)
    except Exception:
        raise Problem('无法读取 NetworkManager 的连接状态。未发送登录信息。') from None

def network_name(profile):
    if profile is None:
        return None
    wireless = profile.get_setting_wireless()
    security = profile.get_setting_wireless_security()
    if not wireless or not security or security.get_key_mgmt() not in ('wpa-psk','sae','wpa-eap','wpa-eap-suite-b-192'):
        return None
    ssid = wireless.get_ssid()
    try:
        return bytes(ssid.get_data()).decode('utf-8') if ssid else None
    except UnicodeError:
        return None

def profiles():
    # Saved, secured connections only. This list never leaves this computer.
    client=nm_client()
    active={c.get_uuid() for c in client.get_active_connections()}
    choices=[]
    for p in client.get_connections():
        ssid=network_name(p)
        if not ssid or not ssid.isprintable():
            continue
        uid=p.get_uuid()
        title=p.get_id() or ''
        name=ssid if title==ssid or not title else f'{ssid} · {title[:26]}'
        if uid in active:
            name+='（当前连接）'
        choices.append(Profile(uid,ssid,name,uid in active))
    return sorted(choices,key=lambda p:(not p.active,p.label))

def current(uuid,ssid):
    client=nm_client()
    for active in client.get_active_connections():
        if active.get_uuid() != uuid or network_name(active.get_connection()) != ssid:
            continue
        for d in active.get_devices():
            if not hasattr(d, 'get_active_access_point'):
                continue
            ap = d.get_active_access_point()
            if not ap or not ap.get_ssid() or bytes(ap.get_ssid().get_data()) != ssid.encode():
                continue
            config = d.get_ip4_config()
            for addr in config.get_addresses() if config else []:
                ip = ipaddress.IPv4Address(addr.get_address())
                if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified):
                    return Link(uuid,d.get_iface(),str(ip),ssid)
    raise OffNet(WRONG_NET)

def locked():
    RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
    if RUNTIME.is_symlink() or RUNTIME.stat().st_uid != os.getuid() or RUNTIME.stat().st_mode & 0o077:
        raise Problem('本机临时目录权限异常。请注销并重新进入桌面。')
    handle = (RUNTIME / 'action.lock').open('a')
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        handle.close()
        raise Problem('上一次校园网操作还在进行中，请稍等。') from None
    return handle

def unit_ctl(*args):
    try:
        return run(['/usr/bin/systemctl','--user',*args],timeout=18).returncode==0
    except (OSError,sp.TimeoutExpired):
        return False


ENTRIES={
    'login':('校园网登录','network-wireless','登录当前连接的校园网'),
    'setup':('校园网设置','preferences-system-network','管理认证地址、用户名和密码'),
}
def desktop_path():
    try:
        r=run(['/usr/bin/xdg-user-dir','DESKTOP'],timeout=3)
        p=Path(os.fsdecode(r.stdout.strip()))
        if r.returncode==0 and p.is_absolute() and p!=HOME and p.is_dir():
            return p
    except (OSError,sp.TimeoutExpired):
        pass
    return None

def launcher(mode):
    name,icon,tip=ENTRIES[mode]
    # Keep the executable and all arguments fixed. No shell for the launcher.
    q=str(MAIN).replace('%','%%')
    if any(ch in q for ch in ('"','\\','$','`','\n','\r')):
        raise Problem('用户目录路径含特殊字符，未创建启动器。')
    return f"""[Desktop Entry]
{MARK}
Type=Application
Name={name}
Comment={tip}
Icon={icon}
Exec=/usr/bin/python3 -I "{q}" {mode}
Terminal=false
StartupNotify=false
Categories=Network;
"""


def targets():
    files={APPS/f'{APP}-{mode}.desktop':(launcher(mode),0o644) for mode in ENTRIES}
    d=desktop_path()
    if d:
        for mode in ENTRIES:
            files[d/(ENTRIES[mode][0]+'.desktop')]=(launcher(mode),0o755)
    return files

def managed(p):
    return (not p.is_symlink() and (not p.exists() or
        (p.is_file() and MARK.encode() in p.read_bytes()[:512])))

def check_files():
    if LIB.is_symlink() or (LIB.exists() and (LIB.stat().st_uid!=os.getuid() or LIB.stat().st_mode & 0o022)):
        raise Problem('安装目录权限不安全。')
    if MAIN.is_symlink() or CONFIG.is_symlink():
        raise Problem('安装路径无效。')
    if any(not managed(p) for p in targets()):
        raise Problem('桌面或应用菜单中已有同名文件，助手没有覆盖它。')
    if USER_UNIT.exists() and not managed(USER_UNIT):
        raise Problem('发现同名服务，无法判断是否属于本助手。安装已停止。')

def retire_legacy():
    # Only stop the older managed service. Fresh installs never register a service.
    if USER_UNIT.exists():
        if not managed(USER_UNIT):
            raise Problem('服务不是本助手创建的，操作已停止。')
        if not unit_ctl('disable','--now',USER_UNIT.name):
            raise Problem('无法停用旧服务。请在当前用户的终端中执行 systemctl --user disable --now campus-portal-kde.service 后重试。')
        if unit_ctl('is-active','--quiet',USER_UNIT.name) or unit_ctl('is-enabled','--quiet',USER_UNIT.name):
            raise Problem('旧服务尚未完全停用，安装已停止。')
        USER_UNIT.unlink()
        unit_ctl('daemon-reload')
    elif (USER_UNIT.parent/'default.target.wants'/USER_UNIT.name).is_symlink():
        raise Problem('旧服务的启动链接仍在，需先停用旧服务。')

def clean_legacy():
    paths=[APPS/(APP+'-logout.desktop')]
    d=desktop_path()
    if d:
        paths.append(d/'校园网下线.desktop')
    for item in paths:
        if managed(item):
            item.unlink(missing_ok=True)
    if legacy_entry():
        LEGACY_FILE.unlink()
    for item in (STATE,EVENT):
        if not item.is_symlink():
            item.unlink(missing_ok=True)

def shortcuts(atomic):
    for p,(data,mode) in targets().items():
        if not managed(p):
            raise Problem('快捷方式名称冲突，未覆盖。')
        atomic(p,data,mode)
    clean_legacy()

def remove_shortcuts():
    for p in targets():
        if managed(p):
            p.unlink(missing_ok=True)
    clean_legacy()

def activate(uid,ssid):
    if not any(p.uuid==uid and p.ssid==ssid for p in profiles()):
        raise Problem('所选网络已被删除或更名。请打开校园网设置重新选择。')
    try:
        result=run(['/usr/bin/nmcli','--wait','18','connection','up','uuid',uid],timeout=21)
    except (OSError,sp.TimeoutExpired):
        raise Problem('切换校园 Wi-Fi 超时，请确认信号和系统保存的 Wi-Fi 密码。') from None
    if result.returncode!=0:
        raise Problem('未能切换到校园 Wi-Fi。请先在 WLAN 中检查信号和已保存的网络。')
