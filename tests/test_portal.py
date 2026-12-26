"""All network replies are synthetic. These tests do not request user credentials."""
import os
import sys
from pathlib import Path
import ctypes as C
import json
import tempfile
import time
import unittest
from unittest.mock import Mock,patch
import io
from src import app,portal as a,windows as w
SITE='http://portal.example.edu:8000'
URL=SITE+'/web'
CFG={'uuid':'test-wifi','ssid':'Campus','single':True,'switch':True,'url':URL,'vault':'secret'}
LINK=a.Link('test-wifi','wifi0','192.0.2.5','Campus')
PROFILE=a.Profile('test-wifi','Campus','Campus',False)
def raw(body='',headers=None,code=200):
    if isinstance(body,dict):
        body=json.dumps(body)
    data=body.encode()
    return (f'HTTP/1.1 {code} X\r\nConnection: close\r\nContent-Length: {len(data)}\r\n'+
            ''.join(f'{k}: {v}\r\n' for k,v in (headers or {}).items())+'\r\n').encode()+data
R=raw('',{'Location':URL+'?from=example'},302)
DOC=raw('<input id="web-auth-user"><input id="web-auth-password"><button id="web-auth-connect"></button><script src="/js/portal/web-auth.js?v=4"></script>')
JS=raw(""" 'web-auth-user' 'web-auth-password' 'redirect-url' 'session-context'
'/web/connect' '/web/clear' '/web/find' '/web/disconnect' """)
L=raw('',{'Set-Cookie':'redirect-url=http%3A%2F%2Fexample.edu%2F%3Fx%3D1%2B2; Path=/'})
OK=raw('success')
IN=raw({'session':{'context':'fresh'}})
OLD=raw({'session':{'context':'stale','started_at':1}})
EXPIRED=raw({'error':121})
DONE=raw({})
class Sock:
    def __init__(self,reply):self.reply=reply;self.sent=b''
    def sendall(self,b):self.sent+=bytes(b)
    def makefile(self,*args,**kwargs):return io.BytesIO(self.reply)
    def close(self):pass

class Tests(unittest.TestCase):
    def setUp(self):
        self.now=Mock(return_value=LINK)
        self.portal=a.Portal(LINK,URL,self.now)
        self.cred=Mock(return_value=['mock-user','mock-password'])
        self.sent=[]
        self.q=[]
        def dial(link,host,port,t):
            self.assertTrue(self.q, 'unexpected request')
            sock=Sock(self.q.pop(0))
            self.sent.append((host,sock))
            return sock
        self.enterContext(patch.object(a,'dial',side_effect=dial))
        self.enterContext(patch.object(a.time,'sleep'))
        self.enterContext(patch.object(a.Portal,'https_ok',return_value=False))
    def login(self,**kw):
        return a.login(self.portal,dict(CFG,**kw),self.cred,Mock())
    def posts(self):
        return [sock.sent.split()[1] for h,sock in self.sent if sock.sent.startswith(b'POST')]
    def test_valid_flow(self):
        self.q=[R,DOC,JS,L,IN,OK]
        self.assertIn('通过',self.login())
        self.assertEqual(self.posts(),[b'/web/connect'])
        for h,s in self.sent:
            if h!='portal.example.edu':
                self.assertNotIn(b'mock-',s.sent)
                self.assertNotIn(b'Cookie:',s.sent)
    def test_detect_no_secret(self):
        self.q=[DOC,JS]
        self.portal.inspect_page()
        self.assertFalse(self.posts())
        self.assertEqual(self.portal.prefix,'/web')
    def test_no_compatible(self):
        self.q=[R,raw('<input type=password>')]
        with self.assertRaises(a.Problem):self.login()
        self.cred.assert_not_called()
        self.assertFalse(self.posts())
    def test_unfamiliar_script(self):
        self.q=[R,DOC,raw('unrelated')]
        with self.assertRaises(a.Problem):self.login()
        self.cred.assert_not_called()
    def test_auth_error_no_retry(self):
        self.q=[R,DOC,JS,L,raw({'error':1,'error_description':'密码错误'})]
        with self.assertRaises(a.Problem):self.login()
        self.assertEqual(len(self.posts()),1)
    def test_stale_once(self):
        self.q=[R,DOC,JS,L,OLD,R,R,R,EXPIRED,EXPIRED,DONE,R,L,IN,OK]
        self.assertIn('重新',self.login())
        self.assertEqual(self.posts(),[b'/web/connect',b'/web/find',b'/web/disconnect',b'/web/clear',b'/web/connect'])
    def test_no_loop(self):
        self.q=[R,DOC,JS,L,OLD,R,R,R,EXPIRED,DONE,R,L,OLD,R,R,R,EXPIRED]
        with self.assertRaises(a.Problem):self.login()
        self.assertEqual(self.posts().count(b'/web/connect'),2)
    def test_multi_protection(self):
        self.q=[R,DOC,JS,L,OLD,R,R,R,EXPIRED]
        with self.assertRaises(a.Problem):self.login(single=False)
        self.assertEqual(self.posts(),[b'/web/connect',b'/web/find'])
    def test_online(self):
        self.q=[OK]
        self.login()
        self.cred.assert_not_called()
    def test_online_error(self):
        self.q=[R,DOC,JS,L,raw({'error':1,'error_description':'已经在线'}),DONE,R,L,IN,OK]
        self.login()
        self.assertEqual(self.posts().count(b'/web/clear'),1)
    def test_invalid_cross(self):
        self.q=[raw('',{'Location':'https://other.example.edu/'},302)]
        with self.assertRaises(a.Problem):self.portal.inspect_page()
        self.assertFalse(self.posts())
    def test_post_guard(self):
        self.portal.prefix='/web'
        with self.assertRaises(a.Problem): self.portal.request('https://example.org/web/connect',{'a':'b'})
        with self.assertRaises(a.Problem): self.portal.request(URL+'/evil',{'a':'b'})
        self.assertFalse(self.sent)
    def test_wifi_changes(self):
        self.q=[R,DOC,JS,L]
        self.now.side_effect=[LINK,a.OffNet('stop')]
        with self.assertRaises(a.OffNet):self.login()
        self.assertFalse(self.posts())
    def test_schemes(self):
        self.assertEqual(a.clean_url('https://PORTAL.EXAMPLE.EDU:443/'),'https://portal.example.edu/web')
        self.assertEqual(a.clean_url('http://192.0.2.6:9956/web/'),'http://192.0.2.6:9956/web')
        for s in ['http://127.0.0.1',URL+'?a=b','file:///web','http://user@host/web','https://bad:70000','http://169.254.169.254/',URL+'#foo',URL+'/../secret','http://a\\x/']:
            with self.assertRaises(a.Problem):a.clean_url(s)
    def test_https(self):
        self.portal=a.Portal(LINK,'https://portal.example.edu/web',self.now)
        self.q=[DOC,JS]
        with patch.object(a.ssl,'create_default_context') as ctx:
            ctx.return_value.wrap_socket.side_effect=lambda s,server_hostname:s
            self.portal.inspect_page()
            self.assertEqual(ctx.return_value.wrap_socket.call_count,2)
    def test_hotspot_to_campus(self):
        with patch.object(app.system,'current',side_effect=[a.OffNet('phone'),a.OffNet('wait'),LINK]),patch.object(app.system,'activate') as up:
            self.assertEqual(app.ensure_network(CFG,Mock()),LINK)
            up.assert_called_once_with('test-wifi','Campus')
    def test_already_campus(self):
        with patch.object(app.system,'current',return_value=LINK),patch.object(app.system,'activate') as up:
            self.assertEqual(app.ensure_network(CFG,Mock()),LINK)
            up.assert_not_called()
    def test_disabled_switch(self):
        with patch.object(app.system,'current',side_effect=a.OffNet('phone')),patch.object(app.system,'activate') as up:
            with self.assertRaises(a.OffNet): app.ensure_network(dict(CFG,switch=False),Mock())
            up.assert_not_called()
    def test_cannot_join(self):
        with patch.object(app.system,'current',side_effect=a.OffNet('phone')),patch.object(app.system,'activate'):
            with self.assertRaises(a.Problem):app.ensure_network(CFG,Mock())
            self.assertFalse(self.sent)
    def test_wrong_wallet_scope(self):
        with patch.object(app.system,'vault_op',return_value=json.dumps({'scope':app.scope(CFG),'pair':['test','dummy']}).encode()):
            self.assertEqual(app.read_pair(CFG),['test','dummy'])
            with self.assertRaises(a.Problem):app.read_pair(dict(CFG,url='https://other.example/web'))
    def test_changed_site_needs_pair(self):
        with self.assertRaisesRegex(a.Problem,'更换'):app.install(PROFILE,'https://other.example/web','','',True,True,CFG)
    def test_native_structure_sizes(self):
        self.assertEqual([C.sizeof(x) for x in (w.Interface,w.Connection,w.ProfileInfo,w.AddrRow,w.Association)],[532,604,516,24,68])
        self.assertEqual(w.Connection.secure.offset,588)
    def test_windows_activation(self):
        uid='00000000-0000-4000-8000-000000000000/Campus'
        api=Mock()
        for name in ['WlanOpenHandle','WlanConnect','WlanCloseHandle']:
            getattr(api,name).return_value=0
        with patch.object(w,'library',return_value=api),patch.object(w,'saved_connections',return_value=[a.Profile(uid,'Campus','Campus',False)]):
            w.activate(uid,'Campus')
            detail=api.WlanConnect.call_args.args[2]._obj
            self.assertEqual((detail.mode,detail.profile,detail.type),(0,'Campus',1))
            api.WlanCloseHandle.assert_called_once()
    def test_windows_vault_write(self):
        api=Mock()
        api.CredWriteW.return_value=1
        with patch.object(w,'library',return_value=api):
            self.assertEqual(w.vault_op('windows','store',b'dummy'),b'')
            saved=api.CredWriteW.call_args.args[0]._obj
            self.assertEqual((saved.kind,saved.persist,saved.length),(1,2,5))
    @unittest.skipIf(sys.platform=='win32','Fedora integration')
    def test_fedora_switch(self):
        with patch.object(app.system,'profiles',return_value=[PROFILE]),patch.object(app.system,'run',return_value=Mock(returncode=0)) as cmd:
            app.system.activate('test-wifi','Campus')
            self.assertEqual(cmd.call_args.args[0][-4:],['connection','up','uuid','test-wifi'])
    @unittest.skipIf(sys.platform=='win32','Fedora integration')
    def test_legacy_stopped_on_update_only(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(app.system,'unit_ctl',side_effect=[True,False,False,True]) as command:
            p=Path(folder)/'test.service'
            with patch.object(app.system,'USER_UNIT',p):
                app.system.retire_legacy()
                command.assert_not_called()
                p.write_text(app.system.MARK)
                app.system.retire_legacy()
                self.assertFalse(p.exists())
                self.assertEqual(command.call_args_list[0].args,('disable','--now','test.service'))
if __name__=='__main__':unittest.main()
