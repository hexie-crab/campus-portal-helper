"""Portal Web adapter shared by Fedora KDE and Windows. No platform state here."""
from __future__ import annotations
import contextlib
import dataclasses
import html
from html.parser import HTMLParser
import http.client
from http.cookies import SimpleCookie
import ipaddress
import json
import re
import socket
import ssl
import struct
import sys
import time
import urllib.parse as parse

PROBES = ('http://detectportal.firefox.com/canonical.html',
          'http://fedoraproject.org/static/hotspot.txt',
          'http://firefox-portal-detection.com/',
          'http://www.msftconnecttest.com/connecttest.txt')
TITLE = '校园宽带助手'
WRONG_NET = '请先手动连接在「校园网设置」里选择的 Wi-Fi。助手没有切换网络。'
DENIED = '认证页拒绝了请求。请核对账号和密码，或打开学校认证页查看提示。助手不会反复提交密码。'
NO_PORTAL = '没有收到校园网的登录跳转。请暂时关闭 VPN 的 TUN，确认 Wi-Fi 后再试。'
TIMEOUT = '认证服务暂时没有回应，结果未确认。请检查校园网连接。'
FAIL_AUTH = '认证服务没有返回可识别的结果。请打开原认证页核对。'
class Problem(Exception):
    pass

class OffNet(Problem):
    pass

@dataclasses.dataclass(frozen=True)
class Link:
    uuid: str
    device: str
    address: str
    ssid: str

@dataclasses.dataclass(frozen=True)
class Profile:
    uuid: str
    ssid: str
    label: str
    active: bool


UNSUPPORTED = '没有识别到兼容的 Portal Web 认证接口。请核对登录页地址。其他认证系统请先用浏览器登录。'
INVALID = '请填写完整的 HTTP 或 HTTPS 登录页地址，不要带账号、密码或临时参数。'
NET_ERR = (OSError, ValueError, http.client.HTTPException)

def clean_url(raw):
    """Normalize a stable login URL, never a captured redirect with account data."""
    text = raw.strip()
    if (len(text)>512 or re.search(r'[\x00-\x20\x7f\\?#@]',text)
            or not text.isascii()):
        raise Problem(INVALID)
    try:
        u=parse.urlsplit(text)
        host=(u.hostname or '').lower()
        port=u.port
        if (u.scheme not in ('http','https') or not host or u.netloc.endswith(':')
                or port==0 or ':' in host or '%' in host or len(host)>253):
            raise Problem(INVALID)
        if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',l) for l in host.split('.')):
            raise Problem(INVALID)
        if host=='localhost' or host.endswith('.localhost'):
            raise Problem(INVALID)
        if re.fullmatch(r'[0-9.]+',host):
            safe_address(host)
    except (ValueError,UnicodeError):
        raise Problem(INVALID) from None
    suffix='' if port in (None,443 if u.scheme=='https' else 80) else ':'+str(port)
    path=u.path.rstrip('/') or '/web'
    if not re.fullmatch(r'(?:/[A-Za-z0-9._~-]+)+',path) or any(x in ('.','..') for x in path.split('/')):
        raise Problem(INVALID)
    return f'{u.scheme}://{host}{suffix}{path}'

def safe_address(ip):
    addr=ipaddress.IPv4Address(ip)
    if (addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local
        or addr.is_reserved or addr in ipaddress.ip_network('0.0.0.0/8')
        or addr in ipaddress.ip_network('198.18.0.0/15')):
        raise ValueError('Invalid destination')
    return str(addr)

def origin(url):
    u=parse.urlsplit(url)
    return f'{u.scheme}://{u.netloc}'

def on_origin(url,base):
    try:
        u=parse.urlsplit(url)
        return (origin(url)==base and u.username is None and u.password is None
                and url.isascii() and not re.search(r'[\x00-\x20\x7f\\]',url))
    except (ValueError,TypeError):
        return False

def dial(link,host,port,timeout):
    # Only the chosen IPv4 Wi-Fi connection, without changes to system routing.
    info=socket.getaddrinfo(host,port,socket.AF_INET,socket.SOCK_STREAM)
    if not info:
        raise OSError('No IPv4')
    address=(safe_address(info[0][4][0]),port)
    sock=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        if sys.platform=='win32':
            sock.setsockopt(socket.IPPROTO_IP,31,struct.pack('!I',int(link.device)))  # IP_UNICAST_IF
        else:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,link.device.encode()+b'\0')
        sock.bind((link.address,0))
        sock.connect(address)
        return sock
    except BaseException:
        sock.close()
        raise

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids=set()
        self.scripts=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if a.get('id'):
            self.ids.add(a['id'])
        if tag=='script' and a.get('src'):
            self.scripts.append(a['src'])

def compatible_script(text, entry):
    # Explicit protocol markers, never execute downloaded scripts.
    if not all(k in text for k in ('web-auth-user','web-auth-password','redirect-url','session-context')):
        return None
    page_path=parse.urlsplit(entry).path
    candidates=['/web']
    if page_path.endswith('/web') and page_path!='/web':
        candidates.insert(0,page_path)
    for prefix in candidates:
        if all(('\''+prefix+'/'+a+'\'') in text or ('"'+prefix+'/'+a+'"') in text
               for a in ('clear','connect','find','disconnect')):
            return prefix
    return None

@dataclasses.dataclass
class Reply:
    status: int
    headers: dict
    body: str

def next_url(reply,url,base):
    dest = reply.headers.get('location','').strip()
    if not dest:
        refresh = reply.headers.get('refresh','')
        m = re.search(r'(?i)url\s*=\s*([^;]+)',refresh)
        if m:
            dest = m.group(1).strip('"\' ')
    if not dest:
        # Match the network's HTML redirect. Never evaluate JavaScript.
        raw = html.unescape(reply.body[:32000]).replace('\\/', '/')
        found = re.search(r'''(?i)(?:location(?:\.href)?\s*=\s*|location\.replace\(\s*|url\s*=\s*)["']?([^\s"'<>\)]+)''',raw)
        if found:
            dest = found.group(1)
        else:
            found = re.search(re.escape(base) + r'''/[^\s'"<>\)]*''',raw)
            if found:
                dest = found.group(0)
    if not dest:
        return None
    try:
        target = parse.urljoin(url,html.unescape(dest))
        return target if on_origin(target,base) else None
    except ValueError:
        return None

def cookie_decode(value):
    # The portal's JavaScript uses decodeURIComponent, not HTML form decoding.
    return parse.unquote(value.strip('"'))


class Portal:
    def __init__(self,link,entry,current):
        self.link=link
        self.entry=clean_url(entry)
        self.origin=origin(self.entry)
        self.current=current
        self.prefix=None
        self.cookies={}

    def guard(self):
        if self.current(self.link.uuid,self.link.ssid)!=self.link:
            raise OffNet('网络已经切换，操作已停止。请确认当前 Wi-Fi。')

    def inspect_page(self):
        """Read the configured page and its own public web-auth script using GET only."""
        self.guard()
        self.prefix=None
        url=self.entry
        for _ in range(4):
            r=self.request(url,timeout=3)
            if not 300<=r.status<400:
                break
            url=next_url(r,url,self.origin)
            if not url:
                raise Problem('登录页跳转到了其他地址。请核实浏览器最终显示的认证地址。')
        if r.status!=200:
            raise Problem(UNSUPPORTED)
        page=Page()
        page.feed(r.body)
        if not {'web-auth-user','web-auth-password','web-auth-connect'}.issubset(page.ids):
            raise Problem(UNSUPPORTED)
        route=compatible_script(r.body,self.entry)
        for src in page.scripts[:24]:
            if route:
                break
            target=parse.urljoin(url,src)
            if (not on_origin(target,self.origin) or len(target)>1024 or not re.fullmatch(
                r'/(?:[A-Za-z0-9_.~-]+/)*web-auth(?:[.-][A-Za-z0-9_-]+)*[.]js',parse.urlsplit(target).path)):
                continue
            js=self.request(target,timeout=3)
            if js.status==200:
                route=compatible_script(js.body,self.entry)
            break
        if not route:
            raise Problem(UNSUPPORTED)
        self.prefix=route
        return '已识别 Portal Web 接口。检测只读取公开页面和脚本，未提交用户名或密码。'

    def request(self, url, form=None, timeout=None):
        local = on_origin(url,self.origin)
        allowed = {self.origin+self.prefix+'/'+k for k in ('connect','clear','disconnect','find')} if self.prefix else set()
        if form is not None:
            if not local or url not in allowed:
                raise Problem('认证地址不匹配，已停止。')
            self.guard()
        elif url not in PROBES and not local:
            raise Problem('页面跳转到了其他站点，已停止。')
        u = parse.urlsplit(url)
        duration = timeout or 4
        headers = {'Connection':'close','User-Agent':'CampusDesktop/1.0',
                   'Accept-Encoding':'identity','Cache-Control':'no-cache'}
        if local and self.cookies:
            headers['Cookie']='; '.join(k+'='+v for k,v in self.cookies.items())
        body = None
        if form is not None:
            headers.update({'Content-Type':'application/x-www-form-urlencoded; charset=UTF-8',
                       'Origin':self.origin,'Referer':self.entry,'X-Requested-With':'XMLHttpRequest',
                       'Accept':'application/json, text/javascript, */*; q=0.01'})
            body = parse.urlencode(form).encode('ascii')
        path = parse.urlunsplit(('','',u.path or '/',u.query,''))
        tls=u.scheme=='https'
        port=u.port or (443 if tls else 80)
        conn=http.client.HTTPConnection(u.hostname,port,timeout=duration)
        headers['Host']=u.netloc
        try:
            conn.sock=dial(self.link,u.hostname,port,duration)
            if tls:
                conn.sock=ssl.create_default_context().wrap_socket(conn.sock,server_hostname=u.hostname)
            if form is not None:
                self.guard()
            conn.request('POST' if form is not None else 'GET',path,body,headers)
            resp = conn.getresponse()
            if local:
                for line in resp.headers.get_all('Set-Cookie',[]):
                    c = SimpleCookie()
                    with contextlib.suppress(Exception):
                        c.load(line)
                    for key, item in c.items():
                        if item['secure'] and not tls:
                            continue
                        if item.value and item['max-age']!='0' and not re.search(r'[\r\n]',item.coded_value):
                            self.cookies[key]=item.coded_value
                        else:
                            self.cookies.pop(key,None)
            text=resp.read(128*1024).decode('utf-8-sig','replace')
            return Reply(resp.status,{k.lower():v for k,v in resp.getheaders()},text)
        finally:
            conn.close()

    def api(self,action,data):
        try:
            if not self.prefix:
                raise Problem(UNSUPPORTED)
            r = self.request(self.origin + self.prefix + '/' + action, data)
        except PermissionError:
            raise Problem('系统不允许将认证请求绑定到校园 Wi-Fi。未改用其他网络。') from None
        if r.status in (401,403):
            return {'error': 'unauthorized'}
        if 300 <= r.status < 400:
            raise Problem('认证页面要求重新跳转，操作已停止。')
        try:
            obj=json.loads(r.body)
        except (ValueError,TypeError):
            raise Problem(FAIL_AUTH) from None
        if not isinstance(obj,dict) or (not 200<=r.status<300 and 'error' not in obj):
            raise Problem(FAIL_AUTH)
        return obj

    def probe(self):
        for url in PROBES:
            try:
                reply = self.request(url,timeout=1.7)
                nxt = next_url(reply,url,self.origin)
                if nxt:
                    return ('portal',nxt)
                if reply.status==200 and reply.body.strip() in ('success','OK','Microsoft Connect Test'):
                    return ('online',None)
            except (OSError,ValueError,http.client.HTTPException):
                continue
        return ('unknown',None)

    def https_ok(self):
        # Only a public, credential-free reachability check. Validate TLS normally.
        host = 'www.baidu.com'
        try:
            with dial(self.link,host,443,2.0) as raw:
                with ssl.create_default_context().wrap_socket(raw,server_hostname=host) as sock:
                    sock.sendall(b'HEAD / HTTP/1.1\r\nHost: www.baidu.com\r\nConnection: close\r\n\r\n')
                    return sock.recv(32).startswith(b'HTTP/')
        except (OSError,ValueError):
            return False

    def redirect_cookie(self, start):
        self.cookies.clear()
        url = start
        for _ in range(6):
            if not on_origin(url,self.origin):
                raise Problem(NO_PORTAL)
            reply = self.request(url)
            val = self.cookies.get('redirect-url')
            if val:
                return cookie_decode(val)
            # Support portals that set this one cookie using a literal in HTML.
            m = re.search(r'''document\.cookie\s*=\s*["']redirect-url=([^;"'\s]+)''',reply.body)
            if m:
                self.cookies['redirect-url']=m.group(1)
                return cookie_decode(m.group(1))
            url = next_url(reply,url,self.origin)
            if not url:
                break
        raise Problem(NO_PORTAL)

    def submit(self, pair, redir):
        if not redir:
            raise Problem(NO_PORTAL)
        return self.api('connect', {'web-auth-user':pair[0], 'web-auth-password':pair[1],
                        'remember-credentials':'false','redirect-url':redir})

    def disconnect(self, context):
        self.cookies['session-context']=parse.quote(context,safe='')
        result = self.api('disconnect',{'context':context})
        return ('error' not in result and result.get('success') is not False
                and not result.get('session'))

    def clear(self, pair):
        self.cookies.pop('session-context',None)
        result = self.api('clear',{'web-auth-user':pair[0],'web-auth-password':pair[1]})
        if (result.get('success') is False or ('error' in result and str(result['error'])!='121')
                or result.get('session')):
            raise Problem(DENIED)
        return 'error' not in result

    def find(self,context):
        self.cookies['session-context']=parse.quote(context,safe='')
        result=self.api('find',{'context':context})
        if result.get('error') in (121, '121', 'unauthorized'):
            return False
        if 'error' in result:
            return None
        return bool(result.get('session'))

def check_login(portal,session):
    # A successful login response can contain an obsolete session. Do not
    # clear it based on a clock difference or a failed public URL alone.
    ctx = session['context']
    try:
        old = float(session.get('started_at') or time.time()) < time.time()-120
    except (TypeError,ValueError):
        old = False
    captive = 0
    for delay in (1.0, 2.0, 3.0):
        time.sleep(delay)
        portal.guard()
        result,_ = portal.probe()
        if result=='online':
            return 'ok'
        if result=='portal':
            captive += 1
        if result=='unknown':
            break
    if portal.https_ok():
        return 'ok'
    found = None
    try:
        found = portal.find(ctx)
    except OffNet:
        raise
    except (Problem,*NET_ERR):
        pass
    if captive>=2 and (old or found is False):
        return 'stale'
    return 'unconfirmed'

def login(portal,config,read_pair,notify):
    pair = None
    for attempt in range(2):
        status,url=portal.probe()
        if status=='online' or (status=='unknown' and portal.https_ok()):
            return '外网已经可用，没有重复提交账号。'
        if not portal.prefix:
            portal.inspect_page()
        token=portal.redirect_cookie(url or portal.entry)
        if not pair:
            pair=read_pair(config)
        result=portal.submit(pair,token)
        if 'error' in result:
            # Never retry a credential failure or an unrecognised error.
            text=str(result.get('error_description',''))
            if (config.get('single') and not attempt and re.search(r'已在线|已经在线|重复登录|already online',text,re.I)
                    and not re.search(r'密码|错误次数|锁定|password',text,re.I)):
                notify('认证页提示账号已在线，正在按单设备设置清理旧会话。')
                portal.clear(pair)
                time.sleep(2)
                continue
            raise Problem(DENIED)
        session=result.get('session')
        if not isinstance(session,dict):
            raise Problem(FAIL_AUTH)
        if type(session.get('context')) is int:
            session['context']=str(session['context'])
        context=session.get('context')
        if not isinstance(context,str) or not context or len(context)>16384:
            raise Problem(FAIL_AUTH)
        state=check_login(portal,session)
        if state=='ok':
            return '已重新认证，外网检测通过。' if attempt else '校园网已登录，外网检测通过。'
        if state!='stale' or attempt or not config.get('single'):
            raise Problem('认证页返回了会话，但外网没有通过检测。请稍后再试，或打开原认证网页核对在线状态。')
        notify('仍被跳转到校园网，旧会话异常。正在下线后重新登录一次。')
        try:
            disconnected=portal.disconnect(context)
        except OffNet:
            raise
        except (OSError,http.client.HTTPException):
            raise Problem(TIMEOUT) from None
        if not disconnected:
            portal.clear(pair)
        time.sleep(2)
    raise Problem(FAIL_AUTH)

