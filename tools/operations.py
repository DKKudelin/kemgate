#!/usr/bin/env python3
"""Managed Linux pilot lifecycle, ACME deployment and local monitoring."""
import argparse
import contextlib
import fcntl
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path

import certificates as certs
import credential_adapters as credentials
import pkcs11

SCHEMA = {'schema', 'state_dir', 'container', 'image', 'server_name', 'listen', 'connect', 'upstream',
          'profile', 'backend_name', 'backend_ca', 'backend_profile', 'credentials', 'health', 'network', 'renewal'}


def atomic_json(path, value):
    temporary = path.with_name('.'+path.name+'-'+uuid.uuid4().hex)
    try:
        certs.write_file(temporary, (json.dumps(value, indent=2)+'\n').encode())
        os.replace(temporary, path)
        certs.sync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def absolute(value):
    if not isinstance(value, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', value) or '..' in Path(value).parts:
        raise ValueError('Use absolute paths with letters, digits, dot, underscore, slash or hyphen')
    return Path(value)


def load_config(path):
    path = pkcs11.protected_file(path)
    config = json.loads(credentials.read_input(path))
    required = {'schema', 'state_dir', 'container', 'image', 'server_name', 'listen', 'connect', 'upstream', 'credentials'}
    if not isinstance(config, dict) or set(config)-SCHEMA or not required <= config.keys() or config['schema'] != 1:
        raise ValueError('Invalid pilot configuration schema/fields')
    absolute(config['state_dir'])
    if not re.fullmatch(r'kemgate-[A-Za-z0-9_.-]+', config['container']):
        raise ValueError('Managed container name must start with kemgate-')
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/:@+-]*', config['image']):
        raise ValueError('Invalid image reference')
    name = certs.pqtls.hostname(config['server_name'])
    certs.pqtls.endpoint(config['listen'], ip_only=True)
    certs.pqtls.endpoint(config['connect'])
    certs.pqtls.upstream(config['upstream'])
    for key in ('profile', 'backend_profile'):
        if config.get(key, 'compat' if key == 'profile' else 'strict') not in certs.pqtls.PROFILES:
            raise ValueError('Unknown TLS profile')
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', config.get('network', 'host')):
        raise ValueError('Invalid Docker network')
    source = config['credentials']
    if not isinstance(source, dict) or source.get('kind') not in {'file', 'pkcs11'}:
        raise ValueError('Credentials kind must be file or pkcs11')
    allowed = {'kind', 'cert', 'key', 'ca_file', 'min_valid_seconds'} if source['kind'] == 'file' else {
              'kind', 'cert', 'key_ref', 'provider_profile', 'ca_file', 'min_valid_seconds'}
    if set(source)-allowed or 'cert' not in source:
        raise ValueError('Unknown or missing credential configuration field')
    for key in ('cert', 'key', 'provider_profile', 'ca_file'):
        if key in source:
            absolute(source[key])
    if source['kind'] == 'file' and not source.get('key'):
        raise ValueError('File source requires key')
    if source['kind'] == 'pkcs11':
        pkcs11.key_uri(source.get('key_ref'))
        if not source.get('provider_profile'):
            raise ValueError('PKCS#11 requires provider_profile')
    window = source.get('min_valid_seconds', 7*86400)
    if type(window) is not int or not 0 <= window <= 366*86400:
        raise ValueError('Invalid credential validity window')
    health = config.get('health', {})
    if (not isinstance(health, dict) or set(health)-{'path', 'status', 'timeout'}
            or not re.fullmatch(r'/[A-Za-z0-9/_.~-]*', health.get('path', '/'))
            or type(health.get('status', 200)) is not int or not 200 <= health.get('status', 200) <= 299
            or type(health.get('timeout', 15)) is not int or not 2 <= health.get('timeout', 15) <= 60):
        raise ValueError('Invalid health-check configuration')
    if 'renewal' in config:
        renewal = config['renewal']
        if (not isinstance(renewal, dict) or set(renewal) != {'lineage'} or source['kind'] != 'file'):
            raise ValueError('Renewal requires a file source and one approved Certbot lineage')
        lineage = absolute(renewal['lineage'])
        if lineage.parent.name != 'live' or not re.fullmatch(r'[A-Za-z0-9_.-]+', lineage.name):
            raise ValueError('Use a Certbot live/<cert-name> lineage')
        if source['cert'] != str(lineage/'fullchain.pem') or source['key'] != str(lineage/'privkey.pem'):
            raise ValueError('Renewal sources must be the configured lineage fullchain.pem/privkey.pem')
    if 'backend_ca' in config:
        absolute(config['backend_ca'])
    if 'backend_name' in config:
        certs.pqtls.hostname(config['backend_name'])
    return path, config


class Pilot:
    def __init__(self, path):
        self.config_path, self.config = load_config(path)
        self.state = absolute(self.config['state_dir'])
        self.label = certs.sha256(str(self.state).encode())
        self.name = self.config['container']
        self.source = self.config['credentials']
        self.provider = pkcs11.Profile(self.source['provider_profile']) if self.source['kind'] == 'pkcs11' else None
        self.store = (pkcs11.HandleStore if self.provider else certs.Store)(self.state/'certificates')

    @contextlib.contextmanager
    def locked(self, *, create=False):
        if create and not self.state.exists():
            self.state.mkdir(mode=0o750)  # Existing parent must be selected by operator.
            os.chown(self.state, -1, 10001)
            self.state.chmod(0o750)
        self.store.safe_directory(self.state)
        descriptor = os.open(self.state/'.operations.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError('Unsafe operations lock')
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ValueError('Another pilot operation is running') from None
            yield self
        finally:
            os.close(descriptor)

    def docker(self, *args, allow_missing=False, timeout=30):
        result = subprocess.run(['docker', *args], capture_output=True, text=True, timeout=timeout)
        if result.returncode:
            if allow_missing and ('No such' in result.stderr or 'not found' in result.stderr):
                return None
            raise RuntimeError('Docker operation failed: '+str(args[0]))
        return result.stdout

    def container(self):
        output = self.docker('container', 'inspect', self.name, allow_missing=True)
        if output is None:
            return None
        details = json.loads(output)[0]
        if (details['Config'].get('Labels') or {}).get('kemgate.managed') != self.label:
            raise ValueError('Existing container is not owned by this pilot')
        return details

    def image(self, value):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/:@+-]*', value):
            raise ValueError('Invalid image reference')
        details = json.loads(self.docker('image', 'inspect', value))[0]
        if (details['Config']['User'] != '10001:10001' or details['Config']['Entrypoint'] != ['nginx']
                or details['Config']['Cmd'] != ['-g', 'daemon off;']):
            raise ValueError('Use a reviewed reference-compatible Nginx image')
        if self.provider and details['Id'] != self.provider.image:
            raise ValueError('Image differs from PKCS#11 profile; use a new reviewed pilot profile for provider upgrades')
        return details['Id']

    def material(self):
        ca = credentials.trust_input(credentials.read_input(self.source['ca_file'])) if self.source.get('ca_file') else None
        if self.provider:
            adapter = pkcs11.PKCS11(self.provider)
            prepared = adapter.prepare(credentials.read_input(self.source['cert']),
                                       credentials.KeyReference.parse(self.source['key_ref']))
            key = prepared.key_reference.locator.encode()
        else:
            adapter = credentials.ReferenceOpenSSL()
            prepared = adapter.prepare(credentials.read_input(self.source['cert']), credentials.read_input(self.source['key']))
            key = prepared.private_key
        metadata = adapter.validate(prepared, name=self.config['server_name'], ca=ca,
                                    min_valid_seconds=self.source.get('min_valid_seconds', 7*86400))
        metadata['credential_adapter'] = adapter.identifier
        return prepared.fullchain, key, metadata, ca

    def deployment(self, target=None):
        target = target or os.readlink(self.state/'active')
        if not re.fullmatch(r'deployments/[a-f0-9]{32}', target):
            raise ValueError('Invalid deployment reference')
        directory = self.state/target
        self.store.safe_directory(directory)
        manifest = directory/'deployment.json'
        pkcs11.protected_file(manifest, group_read=True)
        data = json.loads(manifest.read_text())
        for name, digest in data['files'].items():
            if name not in {'nginx.conf', 'backend-ca.pem', 'frontend-ca.pem'}:
                raise ValueError('Unknown deployment file')
            file = pkcs11.protected_file(directory/name, group_read=True)
            if certs.sha256(file.read_bytes()) != digest:
                raise ValueError('Deployment file changed')
        if (data.get('config_sha256') != certs.sha256(credentials.read_input(self.config_path))
                or data.get('provider_binding') != (self.provider.binding if self.provider else None)):
            raise ValueError('Configuration/provider profile changed; create a separately reviewed pilot configuration')
        return target, directory, data

    def stage(self, image):
        directory = self.state/'deployments'
        if not directory.exists():
            directory.mkdir(mode=0o750); os.chown(directory, -1, 10001); directory.chmod(0o750)
        self.store.safe_directory(directory)
        target = 'deployments/'+uuid.uuid4().hex
        directory = self.state/target
        directory.mkdir(mode=0o750); os.chown(directory, -1, 10001); directory.chmod(0o750)
        options = dict(server_name=self.config['server_name'], listen=self.config['listen'], backend=self.config['upstream'],
                       profile=self.config.get('profile', 'compat'), backend_profile=self.config.get('backend_profile', 'strict'),
                       backend_name=self.config.get('backend_name'),
                       backend_ca='/etc/kemgate/backend-ca.pem' if self.config.get('backend_ca') else None)
        config = pkcs11.render(**options) if self.provider else certs.pqtls.render_gateway(
            cert='/certs/current/fullchain.pem', key='/certs/current/privkey.pem', **options)
        files = {'nginx.conf': config.encode()}
        if self.config.get('backend_ca'):
            files['backend-ca.pem'] = credentials.trust_input(credentials.read_input(self.config['backend_ca']))
        if self.source.get('ca_file'):
            files['frontend-ca.pem'] = credentials.trust_input(credentials.read_input(self.source['ca_file']))
        for name, content in files.items():
            certs.write_file(directory/name, content, 0o440, 10001)
        data = {'image_id': image, 'files': {n: certs.sha256(v) for n, v in files.items()},
                'config_sha256': certs.sha256(credentials.read_input(self.config_path)),
                'provider_binding': self.provider.binding if self.provider else None,
                'created_at': datetime.now(timezone.utc).isoformat()}
        certs.write_file(directory/'deployment.json', (json.dumps(data, indent=2)+'\n').encode(), 0o440, 10001)
        certs.sync_directory(directory); certs.sync_directory(self.state/'deployments')
        return target

    def select(self, target):
        self.deployment(target)
        temporary = self.state/('.active-'+uuid.uuid4().hex)
        try:
            temporary.symlink_to(target); os.replace(temporary, self.state/'active'); certs.sync_directory(self.state)
        finally:
            temporary.unlink(missing_ok=True)

    def run_args(self, target):
        _, directory, data = self.deployment(target)
        command = ['--pull', 'never', '--network', self.config.get('network', 'host'), '--read-only', '--user', '10001:10001',
                   '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '256m', '--cpus', '1',
                   '--pids-limit', '64', '--tmpfs', '/tmp:rw,noexec,nosuid,size=32m,uid=10001,gid=10001,mode=1777',
                   '--mount', f'type=bind,src={self.store.path},dst=/certs,readonly',
                   '--mount', f'type=bind,src={directory/"nginx.conf"},dst=/etc/nginx/nginx.conf,readonly']
        if 'backend-ca.pem' in data['files']:
            command += ['--mount', f'type=bind,src={directory/"backend-ca.pem"},dst=/etc/kemgate/backend-ca.pem,readonly']
        if self.provider:
            command += self.provider.mount_args()
        return command, data['image_id']

    def check(self, target):
        command, image = self.run_args(target)
        name = 'kemgate-preflight-'+uuid.uuid4().hex
        try:
            self.docker('run', '--rm', '--name', name, *command, image, '-t')
        finally:
            self.docker('rm', '-f', name, allow_missing=True)

    def runtime(self, target=None, ca_file=None):
        _, directory, data = self.deployment(target)
        if ca_file is None and 'frontend-ca.pem' in data['files']:
            ca_file = directory/'frontend-ca.pem'
        options = dict(container=self.name, connect=self.config['connect'], server_name=self.config['server_name'],
                       ca_file=ca_file, network=self.config.get('network', 'host'), **self.config.get('health', {}))
        return pkcs11.NginxPKCS11(self.store, profile=self.provider, **options) if self.provider else certs.Nginx(self.store, **options)

    def health(self, target=None):
        _, directory, deployment = self.deployment(target)
        details = self.container()
        if not details or details['Image'] != deployment['image_id']:
            raise ValueError('Running image differs from selected deployment')
        config_mounts = [m for m in details['Mounts'] if m['Destination'] == '/etc/nginx/nginx.conf']
        if (len(config_mounts) != 1 or config_mounts[0]['RW']
                or Path(config_mounts[0]['Source']).resolve() != (directory/'nginx.conf').resolve()):
            raise ValueError('Running configuration differs from selected deployment')
        runtime = self.runtime(target)
        runtime.preflight()
        return runtime.wait(self.store.metadata(self.store.current())['certificate_sha256'])

    def remove(self):
        if self.container():
            self.docker('stop', '--time', '15', self.name)
            self.docker('rm', self.name)

    def launch(self, target):
        command, image = self.run_args(target)
        self.docker('run', '-d', '--name', self.name, '--restart', 'unless-stopped',
                    '--label', 'kemgate.managed='+self.label, *command, image)

    def install(self):
        if (self.state/'active').exists() or (self.state/'active').is_symlink():
            raise ValueError('Pilot already installed')
        self.container()  # Reject collision before copying any key.
        image = self.image(self.config['image'])
        cert, key, metadata, _ = self.material()
        with self.store.locked(create=True):
            if self.store.journal():
                raise ValueError('Certificate store needs recovery')
            if (self.store.path/'current').is_symlink():
                old = self.store.metadata(self.store.current())
                if (old['certificate_sha256'] != metadata['certificate_sha256']
                        or old.get('key_reference') != metadata.get('key_reference')):
                    raise ValueError('Interrupted install contains a different credential; inspect it first')
            else:
                release = self.store.stage(cert, key, metadata); self.store.select(release)
            target = self.stage(image)
            self.check(target)
            self.select(target)
        return {'passed': True, 'installed': True, 'started': False, 'deployment': target, 'image_id': image}

    def start(self):
        if (self.state/'deploy-pending.json').exists():
            raise ValueError('Interrupted update exists; run recover')
        with self.store.locked():
            if self.store.journal():
                raise ValueError('Interrupted certificate rotation exists; run recover')
            target, _, _ = self.deployment()
            self.check(target)
            details = self.container()
            if details and details['State']['Running']:
                return {'passed': True, 'changed': False, 'health': self.health(target)}
            if details:
                self.docker('rm', self.name)
            self.launch(target)
            return {'passed': True, 'started': True, 'health': self.health(target)}

    def recover_update(self):
        journal = self.state/'deploy-pending.json'
        data = json.loads(credentials.read_input(pkcs11.protected_file(journal)))
        previous = data['previous']
        self.deployment(previous)
        self.remove(); self.select(previous); self.launch(previous)
        health = self.health(previous)
        journal.unlink(); certs.sync_directory(self.state)
        return {'passed': True, 'recovered': True, 'deployment': previous, 'health': health}

    def update(self, image):
        if not image:
            raise ValueError('update requires --image with a reviewed locally available image')
        with self.store.locked():
            if self.store.journal() or (self.state/'deploy-pending.json').exists():
                raise ValueError('Recovery required before update')
            previous, _, old = self.deployment()
            self.health(previous)
            image = self.image(image)
            if old['image_id'] == image:
                return {'passed': True, 'changed': False, 'image_id': image}
            target = self.stage(image)
            self.check(target)
            atomic_json(self.state/'deploy-pending.json', {'previous': previous, 'candidate': target})
            try:
                self.remove(); self.select(target); self.launch(target)
                health = self.health(target)
            except BaseException:
                try:
                    self.recover_update()
                except BaseException:
                    raise RuntimeError('Update failed; recovery required (journal retained)') from None
                raise RuntimeError('Update failed; previous deployment restored and health verified') from None
            (self.state/'deploy-pending.json').unlink(); certs.sync_directory(self.state)
            return {'passed': True, 'changed': True, 'deployment': target, 'previous': previous, 'health': health}

    def rotate(self, *, deploy_hook=False):
        if deploy_hook:
            lineage = self.config.get('renewal', {}).get('lineage')
            if not lineage or os.environ.get('RENEWED_LINEAGE') != lineage:
                raise ValueError('Deploy hook accepts only the explicitly configured Certbot lineage')
            domains = os.environ.get('RENEWED_DOMAINS', '').split()
            if self.config['server_name'] not in domains:
                raise ValueError('Renewed domains do not contain this pilot server name')
        try:
            return self._rotate()
        except BaseException:
            atomic_json(self.state/'last-renewal.json', {'at': time.time(), 'passed': False, 'stage': 'deployment'})
            raise

    def _rotate(self):
        if (self.state/'deploy-pending.json').exists():
            raise ValueError('Recover interrupted runtime update before rotation')
        cert, key, metadata, ca = self.material()
        # Freeze trust for validation, activation and rollback. Persisted deployment
        # trust must match; a CA migration is a separately reviewed pilot change.
        _, directory, deployment = self.deployment()
        stored_ca = (directory/'frontend-ca.pem').read_bytes() if 'frontend-ca.pem' in deployment['files'] else None
        if stored_ca != ca:
            raise ValueError('Trust roots changed; prepare an approved transition pilot configuration')
        with self.store.locked():
            runtime = self.runtime()
            context = runtime.preflight()
            if self.provider:
                old = self.store.metadata(self.store.current())
                if metadata['certificate_sha256'] == old['certificate_sha256'] and metadata['key_reference'] != old['key_reference']:
                    raise ValueError('A changed token key locator requires a newly issued certificate')
            result = certs.rotate(self.store, runtime, context, cert, key, metadata)
        atomic_json(self.state/'last-renewal.json', {'at': time.time(), 'passed': True, 'changed': result['changed']})
        return result

    def renew(self, certbot):
        lineage = self.config.get('renewal', {}).get('lineage')
        if not lineage:
            raise ValueError('No approved ACME lineage configured')
        binary = Path(shutil.which(certbot) or certbot).resolve(strict=True)
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError('Install the official Certbot client before enabling renewal')
        lineage = Path(lineage)
        # Issuance/DNS credentials and initial CA policy belong to Certbot. Do not
        # install/download plugins or take shell hook commands from pilot input.
        command = [str(binary), 'renew', '--non-interactive', '--cert-name', lineage.name,
                   '--config-dir', str(lineage.parent.parent), '--no-directory-hooks',
                   '--pre-hook', '', '--post-hook', '', '--deploy-hook', '']
        result = subprocess.run(command, capture_output=True, timeout=600)
        if result.returncode:
            atomic_json(self.state/'last-renewal.json', {'at': time.time(), 'passed': False, 'stage': 'acme'})
            raise RuntimeError('ACME renewal failed; inspect the local Certbot log')
        # Certbot exit0 may mean "not due"; rotate verifies current material and
        # becomes a checked no-op if the certificate is unchanged.
        try:
            return self.rotate()
        except BaseException:
            atomic_json(self.state/'last-renewal.json', {'at': time.time(), 'passed': False, 'stage': 'activation'})
            raise

    def monitor(self, *, warning_days=21, metrics=None):
        if not 0 <= warning_days <= 366:
            raise ValueError('Warning period must be 0..366 days')
        now = time.time()
        result = {'passed': False, 'checked_at': now, 'health_ok': False, 'pending_recovery': False}
        expiry = 0
        with self.store.locked():
            try:
                selected = self.store.current()
                metadata = self.store.metadata(selected)
                result['pending_recovery'] = bool(self.store.journal() or (self.state/'deploy-pending.json').exists())
                chain = certs.certificate_bundle(credentials.read_input(self.store.release(selected)/'fullchain.pem'), 16)
                dates = []
                for certificate in chain:
                    value = certs.openssl('x509', '-noout', '-enddate', data=certificate).decode().strip().split('=', 1)[1]
                    dates.append(parsedate_to_datetime(value).timestamp())
                expiry = min(dates)
                # Probe actual active endpoint, including trust/name/group/status.
                self.health()
                result.update(health_ok=True, certificate_sha256=metadata['certificate_sha256'])
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                result['error'] = 'Certificate store or authenticated endpoint check failed'
        result.update(expires_at=expiry, remaining_seconds=expiry-now, expiry_warning=expiry-now <= warning_days*86400)
        last = self.state/'last-renewal.json'
        renewal = json.loads(credentials.read_input(last)) if last.exists() else {}
        result['renewal_failed'] = renewal.get('passed') is False
        result['passed'] = result['health_ok'] and not result['pending_recovery'] and not result['expiry_warning'] and not result['renewal_failed']
        if metrics:
            write_metrics(Path(metrics), self.name, result, renewal)
        return result

    def recover(self):
        with self.store.locked():
            if (self.state/'deploy-pending.json').exists():
                if self.store.journal():
                    raise ValueError('Both journals present; inspect state before recovery')
                return self.recover_update()
            runtime = self.runtime()
            context = runtime.preflight(recovering=True)
            if self.store.journal():
                return certs.recover(self.store, runtime, context)
            return {'passed': True, 'recovered': False, 'health': self.health()}


def write_metrics(path, name, result, renewal):
    if path.suffix != '.prom' or not re.fullmatch(r'kemgate-[A-Za-z0-9_.-]+', name):
        raise ValueError('Use a .prom textfile and a managed pilot name')
    parent = path.parent
    info = parent.stat()
    if parent.is_symlink() or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
        raise ValueError('Metrics directory must be operator-owned and not writable by group/others')
    values = {'check_timestamp_seconds': result['checked_at'], 'expires_timestamp_seconds': result['expires_at'],
              'health_ok': int(result['health_ok']), 'pending_recovery': int(result['pending_recovery']),
              'renewal_failed': int(result['renewal_failed']), 'renewal_timestamp_seconds': renewal.get('at', 0)}
    data = ''.join(f'kemgate_{key}{{pilot="{name}"}} {value}\n' for key, value in values.items())
    temporary = path.with_name('.'+path.name+'-'+uuid.uuid4().hex)
    try:
        certs.write_file(temporary, data.encode(), 0o644)
        os.replace(temporary, path); certs.sync_directory(parent)
    finally:
        temporary.unlink(missing_ok=True)


def systemd_files(config_path, destination):
    # Render only. Installation/enabling on the actual pilot is an operator step.
    config_path, config = load_config(config_path)
    tool = absolute(str(Path(__file__).resolve()))
    binary = absolute(str(Path(sys.executable).absolute()))
    config_path = absolute(str(config_path))
    if '%' in str(config_path) or '%' in str(tool):
        raise ValueError('Unsupported systemd path')
    destination.mkdir(mode=0o700, exist_ok=True)
    base = config['container']
    common = f'''Type=oneshot
User=root
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=read-only
ProtectSystem=strict
ReadWritePaths={config['state_dir']}
'''
    # Docker access is intentionally privileged; these service hardening options
    # do not sandbox access to the Docker socket. No unit is installed/enabled here.
    files = {
        f'{base}-monitor.service': f'[Unit]\nDescription=KEMGate authenticated certificate monitor\nAfter=docker.service\n[Service]\n{common}ExecStart={binary} {tool} monitor --config {config_path} --metrics {config["state_dir"]}/kemgate.prom\n',
        f'{base}-monitor.timer': f'[Unit]\nDescription=Check KEMGate certificate and endpoint\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\nPersistent=true\n[Install]\nWantedBy=timers.target\n',
    }
    if 'renewal' in config:
        files[f'{base}-renew.service'] = f'[Unit]\nDescription=Renew approved KEMGate ACME lineage\nAfter=network-online.target docker.service\n[Service]\nType=oneshot\nUser=root\nUMask=0077\nExecStart={binary} {tool} renew --config {config_path}\n'
        files[f'{base}-renew.timer'] = '[Unit]\nDescription=Renew KEMGate ACME lineage\n[Timer]\nOnCalendar=*-*-* 03,15:00:00\nRandomizedDelaySec=1h\nPersistent=true\n[Install]\nWantedBy=timers.target\n'
    for name, value in files.items():
        certs.write_file(destination/name, value.encode(), 0o644)
    return {'passed': True, 'rendered': sorted(files), 'enabled': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('plan', 'install', 'start', 'stop', 'status', 'check', 'rotate',
                        'deploy-hook', 'renew', 'monitor', 'update', 'recover', 'systemd'))
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--image')
    parser.add_argument('--certbot', default='certbot')
    parser.add_argument('--metrics', type=Path)
    parser.add_argument('--warning-days', type=int, default=21)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'systemd':
            if not args.output:
                raise ValueError('systemd requires --output')
            result = systemd_files(args.config, args.output)
        else:
            pilot = Pilot(args.config)
            if args.operation == 'plan':
                result = {'passed': True, 'container': pilot.name, 'state_dir': str(pilot.state),
                          'listen': pilot.config['listen'], 'image_id': pilot.image(pilot.config['image']),
                          'credential_kind': pilot.source['kind'], 'network': pilot.config.get('network', 'host'),
                          'changes': ['dedicated pilot directory/store', 'managed Nginx container on start'],
                          'timers_enabled': False}
            else:
                with pilot.locked(create=args.operation == 'install'):
                    if args.operation == 'install': result = pilot.install()
                    elif args.operation == 'start': result = pilot.start()
                    elif args.operation == 'stop':
                        pilot.remove(); result = {'passed': True, 'stopped': True, 'state_retained': True}
                    elif args.operation == 'status':
                        target, _, deployment = pilot.deployment()
                        details = pilot.container()
                        result = {'passed': True, 'deployment': target, 'image_id': deployment['image_id'],
                                  'running': bool(details and details['State']['Running']),
                                  'pending_runtime_recovery': (pilot.state/'deploy-pending.json').exists()}
                    elif args.operation == 'check':
                        target, _, _ = pilot.deployment(); pilot.check(target); result = {'passed': True}
                    elif args.operation in {'rotate', 'deploy-hook'}:
                        result = pilot.rotate(deploy_hook=args.operation == 'deploy-hook')
                    elif args.operation == 'renew': result = pilot.renew(args.certbot)
                    elif args.operation == 'monitor': result = pilot.monitor(warning_days=args.warning_days, metrics=args.metrics)
                    elif args.operation == 'update': result = pilot.update(args.image)
                    else: result = pilot.recover()
        print(json.dumps(result, indent=2))
        return 0 if result.get('passed') else 2
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        print(json.dumps({'passed': False, 'error': str(exc)}, indent=2))
        return 2


if __name__ == '__main__':
    sys.exit(main())
