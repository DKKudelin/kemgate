import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import certificates
import credential_adapters as credentials
import pkcs11
from lab import issue_certificates

URI='pkcs11:token=pilot;id=%01;type=private'


class KeyReferenceTests(unittest.TestCase):
    def test_exact_key_selector_and_no_secret_or_provider_override(self):
        self.assertEqual(pkcs11.key_uri(URI),URI)
        for value in ('pkcs11:object=anything;type=private', URI+'?pin-value=123', URI+';pin-source=file%3Asecret',
                      URI+';module-path=%2Ftmp%2Fevil.so', URI+';id=%02', URI.replace('pilot','bad%0Aname'),
                      URI.replace('%01','%ZZ'), URI.replace('private','public'), URI+';object=bad";'):
            with self.subTest(value=value),self.assertRaises(ValueError):pkcs11.key_uri(value)

    def test_configuration_rejects_module_directive_injection(self):
        self.assertIn('file:/run/secrets/pkcs11-pin',pkcs11.configuration())
        self.assertIn('pkcs11-module-cache-keys = false',pkcs11.configuration())
        for value in ('/tmp/a\nactivate=1','/tmp/../other.so','relative.so','/tmp/$variable'):
            with self.assertRaises(ValueError):pkcs11.configuration(value)


class HandleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp=tempfile.TemporaryDirectory();cls.directory=Path(cls.temp.name)
        issue_certificates(cls.directory)
    @classmethod
    def tearDownClass(cls):cls.temp.cleanup()

    def test_key_possession_and_store_never_require_exported_key(self):
        cert=(self.directory/'gateway.pem').read_bytes()
        class Provider:
            def run(provider,args,*,data):
                return certificates.openssl('dgst','-sha256','-sign',self.directory/'gateway.key',data=data)
        adapter=pkcs11.PKCS11(Provider())
        prepared=adapter.prepare(cert,credentials.KeyReference.parse(URI))
        metadata=adapter.validate(prepared,name='pqtls.test',ca=(self.directory/'ca.pem').read_bytes(),min_valid_seconds=0)
        self.assertIsNone(prepared.private_key)
        self.assertTrue(metadata['key_possession_verified'])
        with tempfile.TemporaryDirectory() as temp:
            store=pkcs11.HandleStore(Path(temp)/'store',reader_gid=os.getegid())
            with store.locked(create=True):
                release=store.stage(cert,URI.encode(),metadata);store.select(release)
                self.assertEqual(store.metadata(release)['key_reference'],URI)
                self.assertEqual(set(p.name for p in (store.path/release).iterdir()),{'fullchain.pem','key.conf','metadata.json'})
                path=store.path/release/'key.conf';path.chmod(0o600);path.write_bytes(pkcs11.key_directive(URI.replace('%01','%02')))
                with self.assertRaisesRegex(ValueError,'mismatch'):store.metadata(release)

    def test_wrong_signing_key_and_file_key_fallback_are_rejected(self):
        cert=(self.directory/'gateway.pem').read_bytes()
        class WrongProvider:
            def run(provider,args,*,data):
                return certificates.openssl('dgst','-sha256','-sign',self.directory/'origin.key',data=data)
        adapter=pkcs11.PKCS11(WrongProvider())
        prepared=adapter.prepare(cert,credentials.KeyReference.parse(URI))
        with self.assertRaises(ValueError):
            adapter.validate(prepared,name='pqtls.test',ca=(self.directory/'ca.pem').read_bytes(),min_valid_seconds=0)
        with self.assertRaises(ValueError):adapter.prepare(cert,(self.directory/'gateway.key').read_bytes())

    def test_provider_config_or_pin_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            target=Path(temp)/'profile';target.write_text('{}');target.chmod(0o600)
            alias=Path(temp)/'alias';alias.symlink_to(target)
            with self.assertRaises(ValueError):pkcs11.protected_file(alias)
            target.chmod(0o644)
            with self.assertRaises(ValueError):pkcs11.protected_file(target)

class RuntimeDirectiveTests(unittest.TestCase):
    def test_preflight_accepts_complete_quoted_uri_and_rejects_duplicate_keys(self):
        from types import SimpleNamespace
        store=SimpleNamespace(path=Path('/srv/kemgate-store'),gid=10001,current=lambda:'releases/'+'a'*32,
                              metadata=lambda target:{'key_reference':URI})
        runtime=object.__new__(pkcs11.NginxPKCS11)
        runtime.store=store;runtime.container='kemgate-test';runtime.connect='127.0.0.1:8443'
        runtime.name='pqtls.test';runtime.ca_file=None;runtime.network='host';runtime.path='/';runtime.status=200
        runtime.profile=SimpleNamespace(image='sha256:'+'1'*64,mounts={},binding='public-profile-binding')
        details={'State':{'Running':True},'Config':{'User':'10001:10001','Entrypoint':['nginx'],
                   'Cmd':['-g','daemon off;'],'Env':['OPENSSL_CONF=/etc/kemgate/openssl.cnf']},
                 'Mounts':[{'Destination':'/certs','Type':'bind','RW':False,'Source':str(store.path)}],
                 'Id':'public-container-id','Image':runtime.profile.image}
        config='ssl_certificate "/certs/current/fullchain.pem";\n'+pkcs11.key_directive(URI).decode()
        for extra in ('','ssl_certificate_key "/other/key";\n'):
            with patch.object(runtime,'command',side_effect=lambda *args:json.dumps([details]) if args[0]=='inspect' else config+extra):
                if extra:
                    with self.assertRaises(ValueError):runtime.preflight()
                else:
                    self.assertEqual(runtime.preflight()['runtime_adapter'],'pkcs11-nginx')

class RSAPossessionTests(unittest.TestCase):
    def test_rsa_proof_requires_pss_instead_of_accepting_pkcs1_only(self):
        from authority_fixture import create
        with tempfile.TemporaryDirectory() as temp:
            directory=Path(temp);create(directory)
            class Provider:
                pkcs1_only=False
                def run(self,args,*,data):
                    options=[] if self.pkcs1_only else args[4:]
                    return certificates.openssl('dgst','-sha256','-sign',directory/'server.key',*options,data=data)
            provider=Provider();adapter=pkcs11.PKCS11(provider)
            prepared=adapter.prepare((directory/'fullchain.pem').read_bytes(),credentials.KeyReference.parse(URI))
            options=dict(name='pqtls.test',ca=(directory/'root.pem').read_bytes(),min_valid_seconds=0)
            self.assertTrue(adapter.validate(prepared,**options)['key_possession_verified'])
            provider.pkcs1_only=True
            with self.assertRaises(ValueError):adapter.validate(prepared,**options)
