"""Windows 10/11: native Wi-Fi, IPv4 and current-user credential integration."""
from __future__ import annotations
import ctypes as C
import os
from pathlib import Path
import socket
import subprocess
import sys
import uuid
from .portal import Link, Profile, Problem, OffNet, WRONG_NET

LIB=Path(os.getenv('LOCALAPPDATA') or Path.home()/'AppData/Local')/'CampusPortal'
MAIN=LIB/'campus.pyz'
CONFIG=LIB/'config.json'
TARGET='CampusPortal/PortalWeb/v2'
VAULTS=('windows',)
DWORD=C.c_uint32
WORD=C.c_uint16
BYTE=C.c_ubyte
VOID=C.c_void_p
WSTR=C.c_wchar_p
GUID=BYTE*16
WNAME=WORD*256
PD=C.POINTER(DWORD)
PV=C.POINTER(VOID)
byref=C.byref
size=C.sizeof

class Interface(C.Structure):
    _fields_=[('guid',GUID),('description',WNAME),('state',DWORD)]
class Association(C.Structure):
    _fields_=[('length',DWORD),('ssid',BYTE*32),('type',DWORD),('bssid',BYTE*6),
              ('phy',DWORD),('phy_index',DWORD),('quality',DWORD),('rx',DWORD),('tx',DWORD)]
class Connection(C.Structure):
    _fields_=[('state',DWORD),('mode',DWORD),('profile',WNAME),('assoc',Association),
              ('secure',DWORD),('eap',DWORD),('auth',DWORD),('cipher',DWORD)]
class AddrRow(C.Structure):
    _fields_=[('addr',BYTE*4),('index',DWORD),('mask',DWORD),('broadcast',DWORD),
              ('size',DWORD),('unused',WORD),('kind',WORD)]
class Credential(C.Structure):
    _fields_=[('flags',DWORD),('kind',DWORD),('target',WSTR),('comment',WSTR),
              ('time',DWORD*2),('length',DWORD),('blob',VOID),('persist',DWORD),
              ('count',DWORD),('attributes',VOID),('alias',WSTR),('username',WSTR)]

def function(library,name,args,ret=DWORD):
    f=getattr(library,name)
    f.argtypes=args
    f.restype=ret
    return f

def library(name):
    return C.WinDLL(name+'.dll',winmode=0x0800,use_last_error=True)

def vault_op(kind,mode,blob=None):
    if kind!='windows':
        raise Problem('密码库类型不匹配。')
    api=library('advapi32')
    if mode=='store':
        if not blob or len(blob)>2560:
            raise Problem('凭据过长，请核对用户名、密码与认证地址。')
        buf=C.create_string_buffer(blob)
        entry=Credential()
        entry.kind=1
        entry.target=TARGET
        entry.username='CampusPortal'
        entry.length=len(blob)
        entry.blob=C.cast(buf,VOID)
        entry.persist=2
        try:
            ok=function(api,'CredWriteW',[C.POINTER(Credential),DWORD])(byref(entry),0)
            return b'' if ok else None
        finally:
            C.memset(buf,0,size(buf))
    if mode=='clear':
        ok=function(api,'CredDeleteW',[WSTR,DWORD,DWORD])(TARGET,1,0)
        return b'' if ok or C.get_last_error()==1168 else None
    if mode!='lookup':
        raise Problem('密码库操作不支持。')
    ptr=VOID()
    if not function(api,'CredReadW',[WSTR,DWORD,DWORD,PV])(TARGET,1,0,byref(ptr)):
        return None
    try:
        e=Credential.from_address(ptr.value)
        return C.string_at(e.blob,e.length) if e.blob and 0<e.length<=2560 else None
    finally:
        function(api,'CredFree',[VOID],None)(ptr)

def addresses():
    api=library('iphlpapi')
    table=function(api,'GetIpAddrTable',[VOID,PD,DWORD])
    n=DWORD()
    table(None,byref(n),0)
    if not 4<=n.value<=8*1024*1024:
        return {}
    buf=C.create_string_buffer(n.value)
    if table(buf,byref(n),0):
        return {}
    count=DWORD.from_buffer(buf).value
    result={}
    for i in range(min(count,(size(buf)-4)//size(AddrRow))):
        row=AddrRow.from_buffer(buf,4+i*size(AddrRow))
        ip=socket.inet_ntoa(bytes(row.addr))
        if ip!='0.0.0.0' and not ip.startswith(('127.','169.254.')):
            result.setdefault(row.index,ip)
    return result

def ifindex(guid):
    api=library('iphlpapi')
    luid=C.c_uint64()
    idx=DWORD()
    if function(api,'ConvertInterfaceGuidToLuid',[VOID,VOID])(byref(guid),byref(luid)):
        return None
    if function(api,'ConvertInterfaceLuidToIndex',[VOID,PD])(byref(luid),byref(idx)):
        return None
    return idx.value

def connections():
    api=library('wlanapi')
    handle=VOID()
    ver=DWORD()
    if function(api,'WlanOpenHandle',[DWORD,VOID,PD,PV])(2,None,byref(ver),byref(handle)):
        raise Problem('系统无线网络服务不可用。请先在 Windows 中打开 Wi-Fi。')
    free=function(api,'WlanFreeMemory',[VOID],None)
    items=VOID()
    found=[]
    try:
        if function(api,'WlanEnumInterfaces',[VOID,VOID,PV])(handle,None,byref(items)) or not items.value:
            raise Problem('不能读取无线网卡，请检查 Windows 的 WLAN 设置。')
        ips=addresses()
        get=function(api,'WlanQueryInterface',[VOID,VOID,DWORD,VOID,PD,PV,VOID])
        for i in range(min(128,DWORD.from_address(items.value).value)):
            interface=Interface.from_address(items.value+8+i*size(Interface))
            if interface.state!=1:
                continue
            n=DWORD()
            data=VOID()
            result=get(handle,byref(interface.guid),7,None,byref(n),byref(data),None)
            if result==5:
                raise Problem('Windows 拒绝读取当前 Wi-Fi。请检查「设置 → 隐私和安全性 → 位置」中对桌面应用的权限，再点刷新。')
            if result or not data.value:
                continue
            try:
                if n.value<size(Connection):
                    continue
                info=Connection.from_address(data.value)
                if not info.secure or not 0<info.assoc.length<=32 or info.state!=1:
                    continue
                try:
                    ssid=bytes(info.assoc.ssid[:info.assoc.length]).decode('utf-8')
                except UnicodeError:
                    continue
                if not ssid.isprintable():
                    continue
                profile=bytes(info.profile).decode('utf-16le',errors='replace').split(chr(0))[0]
                index=ifindex(interface.guid)
                uid=str(uuid.UUID(bytes_le=bytes(interface.guid)))+'/'+profile
                if index and index in ips:
                    found.append(Link(uid,str(index),ips[index],ssid))
            finally:
                free(data)
    finally:
        if items.value:
            free(items)
        function(api,'WlanCloseHandle',[VOID,VOID])(handle,None)
    return found

def profiles():
    active=[Profile(x.uuid,x.ssid,x.ssid+'（当前连接）',True) for x in connections()]
    used={p.uuid for p in active}
    return active+[p for p in saved_connections() if p.uuid not in used]

def current(uid,ssid):
    for link in connections():
        if link.uuid==uid and link.ssid==ssid:
            return link
    raise OffNet(WRONG_NET)

def locked():
    import msvcrt
    LIB.mkdir(exist_ok=True,parents=True)
    f=(LIB/'login.lock').open('a+b')
    f.seek(0)
    try:
        msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
    except OSError:
        f.close()
        raise Problem('登录正在进行，请稍等。') from None
    return f

def prepare():
    try:
        library('user32').SetProcessDPIAware()
    except OSError:
        pass

def powershell():
    return Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'

def check():
    for name in ('wlanapi','iphlpapi','advapi32'):
        library(name)
    if not powershell().is_file() or not Path(sys.executable).with_name('pythonw.exe').is_file():
        raise Problem('需要完整的 Python 3 桌面安装和 Windows PowerShell。')

# No credentials or user-supplied text in this command. Shortcut paths are passed as data.
SHORTCUTS=r"""
$ErrorActionPreference = 'Stop'
$ws = New-Object -ComObject WScript.Shell
$desk = $ws.SpecialFolders.Item('Desktop')
$entries = @()
foreach ($action in @('login','setup')) {
    $name = if ($action -eq 'login') { $env:CP_LOGIN } else { $env:CP_SETUP }
    $path = Join-Path $desk ($name + '.lnk')
    $entry = $ws.CreateShortcut($path)
    $targetArgs = '-I "' + $env:CP_APP + '" ' + $action
    if ((Test-Path -LiteralPath $path) -and $entry.Arguments -ne $targetArgs) { throw 'Name conflict' }
    $entries += ,@($path,$entry,$targetArgs)
}
foreach ($triple in $entries) {
    $path,$entry,$targetArgs = $triple
    if ($env:CP_OP -eq 'delete') {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    } elseif ($env:CP_OP -eq 'create') {
        $entry.TargetPath = $env:CP_PY
        $entry.Arguments = $targetArgs
        $entry.WorkingDirectory = (Split-Path $env:CP_APP)
        $entry.IconLocation = ($env:SystemRoot + '\System32\shell32.dll,17')
        $entry.Save()
    }
}
"""
def shortcut_operation(mode):
    env=dict(os.environ,CP_PY=str(Path(sys.executable).with_name('pythonw.exe')),
             CP_APP=str(MAIN),CP_LOGIN='校园网登录',CP_SETUP='校园网设置',CP_OP=mode)
    r=subprocess.run([str(powershell()),'-NoLogo','-NoProfile','-NonInteractive','-Command',SHORTCUTS],
        env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,timeout=25)
    if r.returncode:
        raise Problem('无法管理桌面快捷方式。请检查是否有同名文件或系统限制。')

def legacy_entry():
    return None

def retire_legacy():
    pass

def check_files():
    if any(p.is_symlink() for p in (LIB,CONFIG,MAIN)):
        raise Problem('安装目录包含重定向，未写入。')
    shortcut_operation('check')

def shortcuts(atomic):
    shortcut_operation('create')

def remove_shortcuts():
    shortcut_operation('delete')

class ProfileInfo(C.Structure):
    _fields_=[('name',WNAME),('flags',DWORD)]
class Params(C.Structure):
    _fields_=[('mode',DWORD),('profile',WSTR),('ssid',VOID),('bssid',VOID),('type',DWORD),('flags',DWORD)]

def saved_connections():
    api=library('wlanapi')
    handle=VOID()
    version=DWORD()
    if function(api,'WlanOpenHandle',[DWORD,VOID,PD,PV])(2,None,byref(version),byref(handle)):
        return []
    free=function(api,'WlanFreeMemory',[VOID],None)
    items=VOID()
    saved=[]
    try:
        if function(api,'WlanEnumInterfaces',[VOID,VOID,PV])(handle,None,byref(items)) or not items.value:
            return []
        for i in range(min(128,DWORD.from_address(items.value).value)):
            interface=Interface.from_address(items.value+8+i*size(Interface))
            profiles_ptr=VOID()
            if function(api,'WlanGetProfileList',[VOID,VOID,VOID,PV])(handle,byref(interface.guid),None,byref(profiles_ptr)) or not profiles_ptr.value:
                continue
            try:
                for j in range(min(4096,DWORD.from_address(profiles_ptr.value).value)):
                    item=ProfileInfo.from_address(profiles_ptr.value+8+j*size(ProfileInfo))
                    name=bytes(item.name).decode('utf-16le',errors='replace').split(chr(0))[0]
                    if name and name.isprintable():
                        uid=str(uuid.UUID(bytes_le=bytes(interface.guid)))+'/'+name
                        saved.append(Profile(uid,name,name+'（已保存）',False))
            finally:
                free(profiles_ptr)
    finally:
        if items.value:
            free(items)
        function(api,'WlanCloseHandle',[VOID,VOID])(handle,None)
    return saved

def activate(uid,ssid):
    if not any(p.uuid==uid for p in saved_connections()):
        raise Problem('请先在 Windows 的 WLAN 设置中保存校园 Wi-Fi，随后在助手中重新选择。')
    guid_text,profile=uid.split('/',1)
    gid=GUID.from_buffer_copy(uuid.UUID(guid_text).bytes_le)
    handle=VOID()
    ver=DWORD()
    api=library('wlanapi')
    if function(api,'WlanOpenHandle',[DWORD,VOID,PD,PV])(2,None,byref(ver),byref(handle)):
        raise Problem('请先打开 Wi-Fi。')
    try:
        # wlan_connection_mode_profile, dot11_BSS_type_infrastructure.
        params=Params(0,profile,None,None,1,0)
        ret=function(api,'WlanConnect',[VOID,VOID,VOID,VOID])(handle,byref(gid),byref(params),None)
        if ret:
            raise Problem('Windows 无法连接所选 Wi-Fi。请在系统中检查网络设置。')
    finally:
        function(api,'WlanCloseHandle',[VOID,VOID])(handle,None)
