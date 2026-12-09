import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
import cryptopro
import operations


def fixture(directory,renewal=False):
    root=Path(directory)
    source={'kind':'file','cert':str(root/'certificate'),'key':str(root/'private-key')}
    config={'schema':1,'state_dir':str(root/'state'),'container':'kemgate-test','image':'pq-tls:0.7.0',
            'server_name':'example.test','listen':'127.0.0.1:8443','connect':'127.0.0.1:8443',
            'upstream':'http://127.0.0.1:8080','credentials':source}
    if renewal:
        lineage=root/'acme/live/example.test';config['renewal']={'lineage':str(lineage)}
        source.update(cert=str(lineage/'fullchain.pem'),key=str(lineage/'privkey.pem'))
    path=root/'pilot.json';path.write_text(json.dumps(config));path.chmod(0o600)
    return path,config


class PilotConfigTests(unittest.TestCase):
    def test_paths_fields_and_container_ownership_namespace_are_constrained(self):
        with tempfile.TemporaryDirectory() as temp:
            path,config=fixture(temp)
            operations.load_config(path)
            for key,value in [('container','nginx-existing'),('state_dir','/tmp/a;echo'),('listen','0.0.0.0:443;'),
                              ('shell_hook','anything'),('image','bad image')]:
                invalid={**config,key:value};path.write_text(json.dumps(invalid))
                with self.subTest(key=key),self.assertRaises(ValueError):operations.load_config(path)

    def test_acme_lineage_cannot_redirect_a_privileged_deploy_hook(self):
        with tempfile.TemporaryDirectory() as temp:
            path,config=fixture(temp,renewal=True)
            operations.load_config(path)
            config['credentials']['key']='/different/key';path.write_text(json.dumps(config))
            with self.assertRaisesRegex(ValueError,'lineage'):operations.load_config(path)

    def test_foreign_lineage_and_wrong_domain_rejected_before_key_reads(self):
        with tempfile.TemporaryDirectory() as temp:
            path,config=fixture(temp,renewal=True);pilot=operations.Pilot(path)
            for lineage,domains in [('/untrusted/lineage','example.test'),(config['renewal']['lineage'],'wrong.test')]:
                with patch.dict(os.environ,RENEWED_LINEAGE=lineage,RENEWED_DOMAINS=domains),patch.object(pilot,'material') as material:
                    with self.assertRaises(ValueError):pilot.rotate(deploy_hook=True)
                    material.assert_not_called()

    def test_failed_acme_and_failed_deployment_remain_visible_to_monitoring(self):
        with tempfile.TemporaryDirectory() as temp:
            path,config=fixture(temp,renewal=True);pilot=operations.Pilot(path)
            pilot.state.mkdir()
            with patch.object(operations.subprocess,'run',return_value=subprocess.CompletedProcess([],1,b'',b'')):
                with self.assertRaisesRegex(RuntimeError,'ACME'):pilot.renew('/usr/bin/true')
            result=json.loads((pilot.state/'last-renewal.json').read_text());self.assertFalse(result['passed'])
            with patch.object(operations.subprocess,'run',return_value=subprocess.CompletedProcess([],0,b'',b'')),\
                 patch.object(pilot,'rotate',side_effect=RuntimeError('reload failed')):
                with self.assertRaises(RuntimeError):pilot.renew('/usr/bin/true')
            result=json.loads((pilot.state/'last-renewal.json').read_text());self.assertEqual(result['stage'],'activation')

    def test_accepted_deploy_hook_failure_sets_persistent_alert_state(self):
        with tempfile.TemporaryDirectory() as temp:
            path,config=fixture(temp,renewal=True);pilot=operations.Pilot(path);pilot.state.mkdir()
            with patch.dict(os.environ,RENEWED_LINEAGE=config['renewal']['lineage'],RENEWED_DOMAINS='example.test'),\
                 patch.object(pilot,'material',side_effect=ValueError('invalid renewed certificate')):
                with self.assertRaises(ValueError):pilot.rotate(deploy_hook=True)
            result=json.loads((pilot.state/'last-renewal.json').read_text())
            self.assertFalse(result['passed']);self.assertEqual(result['stage'],'deployment')

    def test_metrics_are_atomic_and_unsafe_directories_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            result={'checked_at':1,'expires_at':2,'health_ok':True,'pending_recovery':False,'renewal_failed':False}
            output=Path(temp)/'pilot.prom'
            operations.write_metrics(output,'kemgate-test',result,{})
            self.assertIn('kemgate_health_ok{pilot="kemgate-test"} 1',output.read_text())
            self.assertEqual([p.name for p in Path(temp).iterdir()],['pilot.prom'])
            Path(temp).chmod(0o777)
            with self.assertRaises(ValueError):operations.write_metrics(output,'kemgate-test',result,{})

    def test_units_are_rendered_and_not_enabled(self):
        with tempfile.TemporaryDirectory() as temp:
            path,_=fixture(temp,renewal=True)
            result=operations.systemd_files(path,Path(temp)/'units')
            self.assertFalse(result['enabled']);self.assertEqual(len(result['rendered']),4)
            self.assertIn('monitor --config',(Path(temp)/'units/kemgate-test-monitor.service').read_text())
            self.assertIn('RandomizedDelaySec=1h',(Path(temp)/'units/kemgate-test-renew.timer').read_text())


class CryptoProTests(unittest.TestCase):
    def test_vendor_draft_uses_store_serial_without_export_or_pq_claim(self):
        config=cryptopro.render(name='example.test',listen='127.0.0.1:9443',serial='00ab12',upstream='http://127.0.0.1:8080')
        self.assertIn('sspi_certificate 0x00AB12;',config)
        self.assertNotIn('ssl_ecdh_curve',config)
        self.assertNotIn('privkey',config)
        for serial in ('x;include /tmp/a','0xZZ','123'):
            with self.assertRaises(ValueError):cryptopro.serial_number(serial)

    def test_missing_sdk_cannot_be_reported_as_working_gost_tls(self):
        with tempfile.TemporaryDirectory() as temp:
            result=cryptopro.doctor(temp,Path(temp)/'cpnginx')
            self.assertFalse(result['sdk_available']);self.assertFalse(result['gost_tls_verified'])
            self.assertFalse(result['pq_key_exchange_verified']);self.assertFalse(result['license_verified'])

    def test_vendor_probe_disables_curlrc_and_requires_verification(self):
        with tempfile.TemporaryDirectory() as temp:
            ca=Path(temp)/'root';ca.write_text('vendor root fixture')
            responses=[subprocess.CompletedProcess([],0,'200 0',''),subprocess.CompletedProcess([],0,'vendor curl version','')]
            with patch.object(cryptopro.subprocess,'run',side_effect=responses) as run:
                result=cryptopro.probe(curl='/usr/bin/true',connect='127.0.0.1:9443',name='example.test',ca=ca)
            self.assertTrue(result['certificate_verified']);self.assertFalse(result['gost_algorithm_verified'])
            command=run.call_args_list[0].args[0]
            self.assertEqual(command[1],'-q');self.assertNotIn('--insecure',command)
            self.assertIn('--cacert',command);self.assertNotIn('--location',command)
            with patch.object(cryptopro.subprocess,'run',side_effect=[subprocess.CompletedProcess([],60,'200 0',''),responses[1]]):
                self.assertFalse(cryptopro.probe(curl='/usr/bin/true',connect='127.0.0.1:9443',name='example.test',ca=ca)['passed'])
