#!/usr/bin/env python3
"""Disposable integration checks for provider keys and managed pilot operations."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import certificates as certs
import credential_adapters as credentials
import operations
import pkcs11
from lab import issue_certificates, origin_config, run

ROOT = Path(__file__).resolve().parents[1]
SOURCES = ('tools/pilot_lab.py', 'tools/operations.py', 'tools/pkcs11.py', 'tools/pkcs11_rootfs.py',
           'tools/cryptopro.py', 'tools/certificates.py', 'tools/credential_adapters.py',
           'integrations/pkcs11/Dockerfile', 'tests/test_pilot.py', 'tests/test_pkcs11.py',
           'tools/loadclient/cmd/healthcheck/main.go', 'Dockerfile', 'pqtls.py', 'sources.lock.json')


def token_fixture(directory, image):
    tokens = directory/'tokens'; tokens.mkdir(mode=0o700)
    exchange = directory/'exchange'; exchange.mkdir(mode=0o700)
    pin = directory/'token-pin.txt'; pin.write_text(uuid.uuid4().hex+'\n'); pin.chmod(0o440); os.chown(pin, -1, 10001)
    config = directory/'openssl.cnf'; config.write_text(pkcs11.configuration()); config.chmod(0o440); os.chown(config, -1, 10001)
    softhsm = directory/'softhsm.conf'; softhsm.write_text(pkcs11.SOFTHSM_CONFIG); softhsm.chmod(0o440); os.chown(softhsm, -1, 10001)
    # This fixture initializes disposable tokens only. These two vendor test
    # utilities accept PIN in argv; production Profile.run uses only PIN files.
    script = r'''
import json,os,subprocess
from pathlib import Path
pin=Path('/run/secrets/pkcs11-pin').read_text().strip()
def run(args):
 r=subprocess.run(args,capture_output=True,text=True)
 if r.returncode: raise RuntimeError('Disposable token fixture failed: '+args[0]+' code '+str(r.returncode)+': '+r.stderr[-1800:].replace(pin,'[redacted]'))
 return r.stdout
run(['softhsm2-util','--init-token','--free','--label','kemgate-lab','--so-pin',pin,'--pin',pin])
objects=[]
for ident in ('01','02'):
 out=run(['pkcs11-tool','--module','/usr/lib/softhsm/libsofthsm2.so','--token-label','kemgate-lab',
          '--login','--pin',pin,'--keypairgen','--key-type','RSA:2048','--id',ident,'--label','key-'+ident,'--usage-sign'])
 uri='pkcs11:token=kemgate-lab;id=%'+ident+';type=private'
 run(['openssl','req','-new','-key',uri,'-subj','/CN=pqtls.test','-out','/exchange/key-'+ident+'.csr'])
 objects.append(out)
read=subprocess.run(['pkcs11-tool','--module','/usr/lib/softhsm/libsofthsm2.so','--token-label','kemgate-lab',
 '--login','--pin',pin,'--read-object','--type','privkey','--id','01'],capture_output=True)
Path('/exchange/evidence.json').write_text(json.dumps({'nonextractable':all('never extractable' in o for o in objects),
 'private_export_refused':read.returncode!=0 or not read.stdout}))
for path in [Path('/pkcs11'),*Path('/pkcs11').rglob('*')]:
 os.chown(path,10001,10001);path.chmod(0o700 if path.is_dir() else 0o600)
'''
    command = ['docker', 'run', '--rm', '-i', '--network', 'none', '--user', '0:0', '--cap-drop', 'ALL',
               '--cap-add', 'CHOWN', '--cap-add', 'FOWNER', '--cap-add', 'DAC_OVERRIDE',
               '--security-opt', 'no-new-privileges', '--memory', '256m', '--cpus', '1',
               '--env', 'OPENSSL_CONF=/etc/kemgate/openssl.cnf', '--env', 'SOFTHSM2_CONF=/etc/kemgate/softhsm2.conf']
    for source, target, readonly in [(tokens, '/pkcs11', False), (exchange, '/exchange', False),
                    (pin, '/run/secrets/pkcs11-pin', True), (config, '/etc/kemgate/openssl.cnf', True),
                    (softhsm, '/etc/kemgate/softhsm2.conf', True)]:
        command += ['--mount', f'type=bind,src={source},dst={target}'+(',readonly' if readonly else '')]
    result = subprocess.run([*command, '--entrypoint', 'python3', image, '-'], input=script, text=True, capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError('Token fixture failed: '+result.stderr[-1800:])
    return tokens, pin, config, softhsm, exchange


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='pq-tls:0.7.0')
    parser.add_argument('--pkcs11-image', default='pq-tls:0.7.0-pkcs11')
    parser.add_argument('--fixture-image', default='kemgate-pkcs11-fixture:0.7.0')
    parser.add_argument('--report', type=Path, default=ROOT/'reports/pilot.json')
    parser.add_argument('--only', choices=('all', 'file', 'pkcs11'), default='all')
    args = parser.parse_args()
    runtime = ROOT/'.runtime'; runtime.mkdir(exist_ok=True, mode=0o700)
    prefix = 'kemgate-pilotlab-'+uuid.uuid4().hex[:10]
    network = prefix+'-net'
    created=[]; extra_images=[]; pilots=[]; checks=[]; cleanup=[]
    report={'timestamp':datetime.now(timezone.utc).isoformat(), 'checks':checks, 'scope':args.only,
            'tested_sources':{n:hashlib.sha256((ROOT/n).read_bytes()).hexdigest() for n in SOURCES},
            'health_client_sha256':certs.sha256((ROOT/'bin/pqtls-healthcheck').read_bytes())}
    def record(name, passed, **data):
        checks.append({'name':name,'passed':bool(passed),**data}); print(('PASS ' if passed else 'FAIL ')+name,flush=True)
        if not passed: raise RuntimeError('Check failed: '+name)
    temp = tempfile.TemporaryDirectory(prefix=prefix,dir=runtime)
    directory=Path(temp.name)
    try:
        report['images']={kind:run(['docker','image','inspect','--format','{{.Id}}', image]) for kind,image in (
            ('reference',args.image),('pkcs11',args.pkcs11_image),('fixture',args.fixture_image))}
        issue_certificates(directory)
        for path in directory.glob('*.key'): path.chmod(0o600)
        run(['docker','network','create','--internal','--label','kemgate.pilotlab=true',network])
        created.append(('network',network))
        origin=prefix+'-origin'; originconf=directory/'origin.conf';originconf.write_text(origin_config());originconf.chmod(0o444)
        command=['docker','run','-d','--pull','never','--name',origin,'--network',network,'--read-only',
                 '--cap-drop','ALL','--security-opt','no-new-privileges','--memory','128m','--cpus','0.5',
                 '--tmpfs','/tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777']
        for source,target in ((originconf,'/etc/nginx/nginx.conf'),(directory/'origin.pem','/certs/server.pem'),(directory/'origin.key','/certs/server.key')):
            if source.suffix=='.key': source.chmod(0o444) # Disposable key, exact file mount, private parent.
            command+=['--mount',f'type=bind,src={source},dst={target},readonly']
        created.append(('container',origin));run([*command,args.image])
        tokens,pin,opensslconf,softhsmconf,exchange=token_fixture(directory,args.fixture_image)
        evidence=json.loads((exchange/'evidence.json').read_text())
        record('token-generated RSA keys are nonextractable; private object read refused',
               evidence['nonextractable'] and evidence['private_export_refused'])
        providerpath=directory/'provider.json'
        providerpath.write_text(json.dumps({'image':args.pkcs11_image,'openssl_config':str(opensslconf),
             'softhsm_config':str(softhsmconf),'token_directory':str(tokens),'pin_file':str(pin)}));providerpath.chmod(0o600)
        profile=pkcs11.Profile(providerpath)
        # Sign two certificate versions for the same key; key02 is a mismatch fixture.
        for ident,serial in (('01','1001'),('01-new','1002'),('02','1003')):
            csr=exchange/('key-'+('01' if ident.startswith('01') else ident)+'.csr')
            subprocess.run(['openssl','x509','-req','-in',str(csr),'-CA',str(directory/'ca.pem'),
                '-CAkey',str(directory/'ca.key'),'-set_serial',serial,'-days','2','-extfile',str(directory/'gateway.ext'),
                '-out',str(directory/('token-'+ident+'.pem'))],check=True,capture_output=True)
        uri='pkcs11:token=kemgate-lab;id=%01;type=private'
        adapter=pkcs11.PKCS11(profile)
        certdata=(directory/'token-01.pem').read_bytes()
        prepared=adapter.prepare(certdata,credentials.KeyReference.parse(uri))
        metadata=adapter.validate(prepared,name='pqtls.test',ca=(directory/'ca.pem').read_bytes(),min_valid_seconds=0)
        record('PKCS11 challenge signature matches certificate; key bytes absent',prepared.private_key is None and metadata['key_possession_verified'])
        try:
            wrong=adapter.prepare(certdata,credentials.KeyReference.parse(uri.replace('%01','%02')))
            adapter.validate(wrong,name='pqtls.test',ca=(directory/'ca.pem').read_bytes(),min_valid_seconds=0)
        except ValueError: record('mismatched token key rejected',True)
        else: record('mismatched token key rejected',False)
        originalpin=pin.read_bytes();pin.write_text('deliberately-wrong-disposable-pin\n')
        try:
            adapter.validate(prepared,name='pqtls.test',ca=(directory/'ca.pem').read_bytes(),min_valid_seconds=0)
        except ValueError: record('wrong PIN rejected without fallback or export',True)
        else: record('wrong PIN rejected without fallback or export',False)
        finally: pin.write_bytes(originalpin)
        for kind,image,certificate,key in [('file',args.image,directory/'gateway.pem',directory/'gateway.key'),
                                           ('pkcs11',args.pkcs11_image,directory/'token-01.pem',None)]:
            if args.only != 'all' and kind != args.only: continue
            name=prefix+'-'+kind
            source={'kind':kind,'cert':str(certificate),'ca_file':str(directory/'ca.pem'),'min_valid_seconds':0}
            if kind=='file':
                lineage=directory/'acme/live/pqtls.test';lineage.mkdir(parents=True,mode=0o700)
                shutil.copyfile(certificate,lineage/'fullchain.pem');shutil.copyfile(key,lineage/'privkey.pem')
                source.update(cert=str(lineage/'fullchain.pem'),key=str(lineage/'privkey.pem'))
            else:source.update(key_ref=uri,provider_profile=str(providerpath))
            config={'schema':1,'state_dir':str(directory/('state-'+kind)),'container':name,'image':image,
                'server_name':'pqtls.test','listen':'0.0.0.0:8443','connect':name+':8443','network':network,
                'upstream':'https://'+origin+':8443','backend_name':'origin.pqtls.test','backend_ca':str(directory/'ca.pem'),
                'profile':'strict','credentials':source}
            if kind=='file':config['renewal']={'lineage':str(lineage)}
            configpath=directory/('pilot-'+kind+'.json');configpath.write_text(json.dumps(config));configpath.chmod(0o600)
            pilot=operations.Pilot(configpath);pilots.append(pilot)
            with pilot.locked(create=True):
                record(kind+' install validates actual Nginx config',pilot.install()['passed'])
                record(kind+' start verifies hybrid TLS/name/CA/HTTP',pilot.start()['health']['certificate_verified'])
                if kind=='pkcs11':
                    for label,group,sni in [('classical key exchange', 'X25519', 'pqtls.test'),
                                            ('unknown SNI', certs.pqtls.PQ_GROUP, 'wrong.pqtls.test')]:
                        probe=certs.pqtls.run_openssl(['s_client','-connect',name+':8443','-servername',sni,
                            '-verify_hostname','pqtls.test','-verify_return_error','-brief','-tls1_3','-groups',group],
                            image=args.image,ca_file=directory/'ca.pem',network=network,data='')
                        record('PKCS11 strict endpoint rejects '+label,probe.returncode!=0
                               and not certs.pqtls.parse_handshake(probe)['connected'])
                record(kind+' repeat start is a checked no-op',pilot.start()['changed'] is False)
                metrics=pilot.state/'health.prom'
                monitored=pilot.monitor(warning_days=0,metrics=metrics)
                record(kind+' monitor publishes verified endpoint and expiry metrics',monitored['passed'] and 'kemgate_health_ok' in metrics.read_text())
                record(kind+' expiry warning returns a failed check',not pilot.monitor(warning_days=21)['passed'])
                old=pilot.store.current()
                if kind=='pkcs11':
                    certificate.write_bytes((directory/'token-01-new.pem').read_bytes())
                    result=pilot.rotate()
                    record('PKCS11 renewal switches certificate using token key',result['changed'] and result['health']['certificate_verified'])
                    record('PKCS11 release contains no PEM private key',not (pilot.store.release(pilot.store.current())/'privkey.pem').exists())
                    candidate=pilot.store.current()
                    oldmeta=pilot.store.metadata(old)
                    # Simulate termination after selection but before journal clear.
                    driver=pilot.runtime();context=driver.preflight()
                    pilot.store.journal({'previous':old,'candidate':candidate,'context':context})
                    result=pilot.recover()
                    record('PKCS11 interrupted rotation recovers old certificate via real TLS',result['recovered'] and pilot.store.current()==old)
                    replacement=adapter.prepare((directory/'token-02.pem').read_bytes(),
                        credentials.KeyReference.parse(uri.replace('%01','%02')))
                    replacement_metadata=adapter.validate(replacement,name='pqtls.test',
                        ca=(directory/'ca.pem').read_bytes(),min_valid_seconds=0)
                    with pilot.store.locked():
                        driver=pilot.runtime();context=driver.preflight()
                        changed=certs.rotate(pilot.store,driver,context,replacement.fullchain,
                            replacement.key_reference.locator.encode(),replacement_metadata)
                    record('PKCS11 key replacement negotiates TLS with a second nonextractable key',
                           changed['key_changed'] and changed['health']['certificate_verified'])
                else:
                    record('unchanged certificate rotation is a verified no-op',pilot.rotate()['changed'] is False)
                    subprocess.run(['openssl','x509','-req','-in',str(directory/'gateway.csr'),
                        '-CA',str(directory/'ca.pem'),'-CAkey',str(directory/'ca.key'),'-set_serial','2002',
                        '-days','2','-extfile',str(directory/'gateway.ext'),'-out',str(lineage/'fullchain.pem')],
                        check=True,capture_output=True)
                    with patch.dict(os.environ,RENEWED_LINEAGE=str(lineage),RENEWED_DOMAINS='pqtls.test'):
                        result=pilot.rotate(deploy_hook=True)
                    record('approved ACME deploy hook activates renewed certificate with verified TLS',result['changed'] and result['health']['certificate_verified'])
                    # Runtime upgrade with a real candidate container and injected
                    # failure of its confirmation. Recovery probes the old image.
                    upgrade=prefix+'-upgrade'
                    dockerfile=f'FROM {args.image}\nLABEL kemgate.pilot.fixture="{prefix}"\n'
                    build=subprocess.run(['docker','build','-q','-t',upgrade,'-'],input=dockerfile,text=True,capture_output=True,timeout=60)
                    if build.returncode: raise RuntimeError('Update fixture build failed')
                    extra_images.append(upgrade)
                    previous=pilot.deployment()[0]
                    record('runtime upgrade starts candidate and verifies TLS',pilot.update(upgrade)['changed'])
                    record('runtime upgrade retains previous deployment',pilot.deployment()[0]!=previous)
                    new=pilot.deployment()[0]
                    old_image=pilot.deployment(previous)[2]['image_id']
                    health=pilot.health
                    def fail_candidate(target=None):
                        current=pilot.deployment(target)
                        if current[2]['image_id']==old_image: raise RuntimeError('injected candidate confirmation failure')
                        return health(target)
                    with patch.object(pilot,'health',side_effect=fail_candidate):
                        try: pilot.update(args.image)
                        except RuntimeError as exc:
                            record('failed candidate confirmation restores previous runtime and verified TLS',
                                   'restored and health verified' in str(exc) and pilot.deployment()[0]==new)
                        else: record('failed candidate confirmation restores previous runtime and verified TLS',False)
                    # Actual interrupted deployment selection and process replacement.
                    operations.atomic_json(pilot.state/'deploy-pending.json',{'previous':previous,'candidate':new})
                    record('interrupted runtime upgrade is recoverable',pilot.recover()['recovered'] and pilot.deployment()[0]==previous)
                record(kind+' final authenticated endpoint health',pilot.health()['certificate_verified'])
                pilot.remove()
                record(kind+' stop retains credential/deployment state',pilot.container() is None and (pilot.state/'active').is_symlink())
    except (Exception,KeyboardInterrupt) as exc:
        report['error']=str(exc) or 'Interrupted';print('PILOT LAB ERROR: '+report['error'],file=sys.stderr,flush=True)
        for pilot in pilots:
            details=pilot.container()
            if details:
                result=subprocess.run(['docker','logs','--tail','12',pilot.name],capture_output=True,text=True,timeout=10)
                # Disposable fixture diagnostics only; never include PIN values.
                diagnostic=result.stderr[-4000:]
                if pilot.provider:
                    diagnostic=diagnostic.replace(pilot.provider.pin.read_text().strip(),'[redacted]')
                print('Fixture gateway diagnostics: '+diagnostic,file=sys.stderr,flush=True)
                original_run=subprocess.run
                def capture_health(command, **kwargs):
                    result=original_run(command, **kwargs)
                    if '/healthcheck' in command:
                        print('Fixture verifier diagnostics: '+str(result.stdout)[-2000:]+' '+str(result.stderr)[-1000:],file=sys.stderr,flush=True)
                    return result
                with patch.object(subprocess,'run',side_effect=capture_health):
                    try:
                        driver=pilot.runtime();driver.preflight()
                        driver.health(pilot.store.metadata(pilot.store.current())['certificate_sha256'])
                    except Exception as diagnostic_error:
                        print('Fixture verifier error: '+str(diagnostic_error),file=sys.stderr,flush=True)
    finally:
        for pilot in reversed(pilots):
            try: pilot.remove()
            except Exception: cleanup.append(pilot.name)
        for kind,name in reversed(created):
            try: run(['docker', 'rm' if kind=='container' else 'network', '-f' if kind=='container' else 'rm', name])
            except Exception: cleanup.append(name)
        for image in extra_images:
            try: run(['docker','image','rm',image])
            except Exception: cleanup.append(image)
        temp.cleanup()
        report['cleanup_ok']=not cleanup;report['cleanup_errors']=cleanup
        report['passed']=bool(checks) and all(c['passed'] for c in checks) and not report.get('error') and not cleanup
        args.report.parent.mkdir(exist_ok=True,parents=True);args.report.write_text(json.dumps(report,indent=2)+'\n')
    print('Report: '+str(args.report),flush=True)
    return 0 if report['passed'] else 2


if __name__=='__main__':sys.exit(main())
