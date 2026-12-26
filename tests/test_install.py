"""Dry run an update in an isolated folder, never touching the real wallet."""
import contextlib
import json
from pathlib import Path
import subprocess
import tempfile
import sys
from unittest import TestCase,skipIf
from unittest.mock import Mock,patch
from src import app, portal

@skipIf(sys.platform=='win32','Fedora integration')
class Install(TestCase):
    def setUp(self):
        from src import fedora as f
        self.system=f
        self.tmp=self.enterContext(tempfile.TemporaryDirectory())
        root=Path(self.tmp)
        lib=root/'lib'
        self.d=root/'Desktop'
        self.d.mkdir()
        for k,p in dict(LIB=lib, MAIN=lib/'campus.pyz',CONFIG=lib/'config.json',
            APPS=root/'apps',LEGACY_FILE=lib/'campus.py',STATE=root/'session',
            EVENT=root/'event',USER_UNIT=root/'unit'/'test.service').items():
            self.enterContext(patch.object(f,k,p))
        self.enterContext(patch.object(f,'desktop_path',return_value=self.d))
        self.unit=self.enterContext(patch.object(f,'unit_ctl',side_effect=[True,False,False,True]))
        self.wallet=None
        def mock(kind,op,blob=None):
            if op=='store':self.wallet=blob
            if op=='clear':self.wallet=None
            return self.wallet if op=='lookup' else b''
        self.enterContext(patch.object(f,'vault_op',side_effect=mock))
        self.p=portal.Profile('test-id','Demo','Demo',False)
        self.url='https://portal.example.edu/web'
    def test_new_install(self):
        f=self.system
        app.install(self.p,self.url,'dummy-user','dummy-secret',True,True,None)
        self.unit.assert_not_called()
        self.assertEqual(app.read_pair(app.config()),['dummy-user','dummy-secret'])
        self.assertTrue(f.MAIN.is_file())
        self.assertTrue(app.config()['switch'])
        self.assertIn('OK:',subprocess.check_output([sys.executable,'-I',str(f.MAIN),'--check'],text=True))
        self.assertEqual(sorted(p.stem for p in self.d.iterdir()),['校园网登录','校园网设置'])
        for p in self.d.iterdir():
            subprocess.run(['desktop-file-validate',str(p)],check=True)
        self.assertNotIn('dummy-',f.CONFIG.read_text())
        app.remove(app.config())
        self.assertFalse(f.MAIN.exists())
        self.assertFalse(self.wallet)
    def test_upgrade(self):
        f=self.system
        self.wallet=json.dumps(['dummy','fake']).encode()
        f.USER_UNIT.parent.mkdir()
        f.USER_UNIT.write_text(f.MARK)
        f.CONFIG.parent.mkdir()
        f.CONFIG.write_text(json.dumps(dict(uuid=self.p.uuid,ssid=self.p.ssid,single=True,vault='secret',auto=True)))
        (self.d/'校园网下线.desktop').write_text(f.MARK)
        with patch.object(f,'legacy_entry',return_value=self.url):
            f.LEGACY_FILE.write_text('# dummy')
            old=app.config()
            app.install(self.p,self.url,'','',True,True,old)
        self.assertEqual(app.read_pair(app.config()),['dummy','fake'])
        self.assertFalse((self.d/'校园网下线.desktop').exists())
        self.assertFalse(f.USER_UNIT.exists())
        self.assertNotIn('auto',app.config())
        self.assertTrue(app.config()['single'])
    def test_foreign_file_preserved(self):
        p=self.d/'校园网登录.desktop'
        p.write_text('mine')
        with self.assertRaises(portal.Problem):app.install(self.p,self.url,'x','y',False,True,None)
        self.assertEqual(p.read_text(),'mine')
        self.assertIsNone(self.wallet)

@skipIf(sys.platform=='win32','Fedora integration')
class FedoraAddress(TestCase):
    """Exercise current() instead of replacing it with a mock."""
    def setUp(self):
        from src import fedora
        import gi
        gi.require_version('NM','1.0')
        from gi.repository import NM,GLib
        import socket
        self.f=fedora
        self.uid='00000000-0000-4000-8000-000000000000'
        self.ssid='TestCampus'
        settings=NM.SimpleConnection.new()
        radio=NM.SettingWireless.new()
        radio.props.ssid=GLib.Bytes.new(self.ssid.encode())
        sec=NM.SettingWirelessSecurity.new()
        sec.props.key_mgmt='wpa-psk'
        settings.add_setting(radio)
        settings.add_setting(sec)
        active=Mock()
        active.get_connection.return_value=settings
        active.get_uuid.return_value=self.uid
        device=Mock()
        device.get_iface.return_value='wlan0'
        device.get_active_access_point.return_value.get_ssid.return_value=radio.get_ssid()
        active.get_devices.return_value=[device]
        self.addresses=device.get_ip4_config.return_value.get_addresses
        self.addresses.return_value=[NM.IPAddress.new(socket.AF_INET,ip,24) for ip in
                                     ('127.0.0.1','169.254.5.2','192.0.2.17')]
        self.connections=self.enterContext(patch.object(fedora,'nm_client')).return_value.get_active_connections
        self.connections.return_value=[active]
        self.active=active
    def test_active_campus_ipv4(self):
        result=self.f.current(self.uid,self.ssid)
        self.assertEqual(result.address,'192.0.2.17')
        self.assertEqual(result.device,'wlan0')
    def test_hotspot_switch_and_read_ipv4(self):
        self.connections.side_effect=[[],[self.active]]
        profile={'uuid':self.uid,'ssid':self.ssid,'switch':True}
        with patch.object(self.f,'activate') as switch,patch.object(app.time,'sleep'):
            link=app.ensure_network(profile,Mock())
            switch.assert_called_once_with(self.uid,self.ssid)
            self.assertEqual(link.address,'192.0.2.17')
    def test_no_usable_address(self):
        self.addresses.return_value=self.addresses.return_value[:2]
        with self.assertRaises(portal.OffNet):
            self.f.current(self.uid,self.ssid)

@skipIf(sys.platform=='win32','Fedora integration')
class Repair(TestCase):
    def test_no_config_or_credentials_needed(self):
        from src import fedora
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'campus.pyz'
            p.write_bytes(app.program())
            before=p.read_bytes()
            with patch.object(fedora,'MAIN',p), patch.object(fedora,'vault_op') as vault, patch.object(app,'config') as cfg:
                self.assertIn('修复完成',app.repair())
                self.assertEqual(before,p.read_bytes())
                vault.assert_not_called()
                cfg.assert_not_called()
    def test_preserves_local_modifications(self):
        from src import fedora
        import zipfile
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'campus.pyz'
            p.write_bytes(app.program())
            with zipfile.ZipFile(p,'a') as z:
                z.writestr('private-edit.txt','sample')
            before=p.read_bytes()
            with patch.object(fedora,'MAIN',p),self.assertRaises(portal.Problem):
                app.repair()
            self.assertEqual(before,p.read_bytes())
    def test_no_missing_global_imports(self):
        import builtins,symtable
        for p in (Path(__file__).resolve().parent.parent/'src').glob('*.py'):
            top=symtable.symtable(p.read_text(encoding='utf8'),p.name,'exec')
            valid=set(top.get_identifiers())|set(dir(builtins))|{'__file__','__name__'}
            stack=[top]
            while stack:
                t=stack.pop()
                stack.extend(t.get_children())
                for symbol in t.get_symbols():
                    if symbol.is_global() and symbol.is_referenced():
                        self.assertIn(symbol.get_name(),valid,(p,t.get_name(),symbol.get_name()))
