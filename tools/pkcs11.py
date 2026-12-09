#!/usr/bin/env python3
"""PKCS#11 pilot: non-exported keys, reference rotation journal and verified TLS."""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from urllib.parse import unquote_to_bytes

import certificates as certs
import credential_adapters as credentials

OPENSSL_CONFIG = '''openssl_conf = kemgate_init
config_diagnostics = 1
[kemgate_init]
providers = kemgate_providers
[kemgate_providers]
default = kemgate_default
pkcs11 = kemgate_pkcs11
[kemgate_default]
activate = 1
[kemgate_pkcs11]
module = /opt/kemgate/pkcs11-provider.so
pkcs11-module-path = {module}
pkcs11-module-token-pin = file:/run/secrets/pkcs11-pin
pkcs11-module-cache-keys = false
{quirks}
activate = 1
'''
SOFTHSM_CONFIG = ('directories.tokendir = /pkcs11\nobjectstore.backend = file\nlog.level = ERROR\n'
                  'slots.removable = false\nlibrary.reset_on_fork = true\n')


def key_uri(value):
    # Deliberately narrow RFC7512 profile. No query attributes, module selection,
    # PIN sources, shell commands, wildcards or duplicate fields from key input.
    if not isinstance(value, str) or not value.startswith('pkcs11:') or len(value) > 1024:
        raise ValueError('Expected a bounded PKCS#11 URI')
    fields = {}
    for item in value[7:].split(';'):
        name, sep, encoded = item.partition('=')
        if (name not in {'token', 'id', 'type', 'object', 'serial', 'manufacturer', 'model'}
                or name in fields or not sep or not encoded
                or re.search(r'%(?![0-9a-fA-F]{2})', encoded)
                or not re.fullmatch(r'(?:[A-Za-z0-9_.~-]|%[0-9a-fA-F]{2})+', encoded)):
            raise ValueError('Unsupported PKCS#11 URI attribute or encoding; keep PIN outside URI')
        fields[name] = unquote_to_bytes(encoded)
    if (not {'token', 'id', 'type'} <= fields.keys() or fields['type'] != b'private'
            or any(c < 32 or c == 127 for k, v in fields.items() if k != 'id' for c in v)):
        raise ValueError('PKCS#11 URI requires an exact token, object id and type=private')
    return value


def configuration(module='/usr/lib/softhsm/libsofthsm2.so'):
    if (not re.fullmatch(r'/[A-Za-z0-9_./-]+', module) or '..' in Path(module).parts):
        raise ValueError('Use an absolute reviewed module path inside the image')
    # SoftHSM2 2.6.1 has a documented OpenSSL process-exit destructor race.
    # Apply its provider workaround only to this test driver, not vendor HSMs.
    quirks = ('pkcs11-module-quirks = no-deinit\npkcs11-module-load-behavior = early'
              if module == '/usr/lib/softhsm/libsofthsm2.so' else '')
    return OPENSSL_CONFIG.format(module=module, quirks=quirks)


def protected_file(path, *, group_read=False):
    path = Path(path).absolute()
    details = path.lstat()
    if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
            or stat.S_IMODE(details.st_mode) & (0o027 if group_read else 0o077)):
        raise ValueError('Profile/secrets must be operator-owned regular files with restricted access')
    return path


class Profile:
    """Operator-controlled provider configuration, never supplied by a certificate."""
    def __init__(self, path):
        self.path = protected_file(path)
        self.data = json.loads(credentials.read_input(self.path))
        required = {'image', 'openssl_config', 'softhsm_config', 'token_directory', 'pin_file'}
        if set(self.data) != required:
            raise ValueError('PKCS#11 profile must contain exactly the documented five fields')
        self.config = protected_file(self.data['openssl_config'], group_read=True)
        self.softhsm = protected_file(self.data['softhsm_config'], group_read=True)
        self.pin = protected_file(self.data['pin_file'], group_read=True)
        self.tokens = Path(self.data['token_directory']).absolute()
        if self.tokens.is_symlink() or not self.tokens.is_dir():
            raise ValueError('Token directory must be a dedicated real directory')
        if any(',' in str(p) or '\n' in str(p) for p in (self.config, self.softhsm, self.pin, self.tokens)):
            raise ValueError('Unsupported mount path')
        pin = credentials.read_input(self.pin)
        if len(pin) > 4096 or not pin.endswith(b'\n') or b'\n' in pin[:-1] or b'\r' in pin or b'\x00' in pin:
            raise ValueError('PIN file must contain one bounded line ending in newline')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._/:@+-]*', self.data['image']):
            raise ValueError('Invalid provider image')
        result = subprocess.run(['docker', 'image', 'inspect', self.data['image']], capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise ValueError('Provider image must already exist locally')
        details = json.loads(result.stdout)[0]
        if (details['Config']['User'] != '10001:10001'
                or 'OPENSSL_CONF=/etc/kemgate/openssl.cnf' not in details['Config']['Env']
                or 'SOFTHSM2_CONF=/etc/kemgate/softhsm2.conf' not in details['Config']['Env']):
            raise ValueError('Use the reviewed PKCS#11 runtime image and UID')
        self.image = details['Id']
        self.mounts = {self.config: '/etc/kemgate/openssl.cnf', self.softhsm: '/etc/kemgate/softhsm2.conf',
                       self.pin: '/run/secrets/pkcs11-pin', self.tokens: '/pkcs11'}
        self.binding = certs.sha256(json.dumps({'image': self.image,
            'mounts': {str(k): v for k, v in self.mounts.items()},
            'config_sha256': certs.sha256(self.config.read_bytes()),
            'softhsm_sha256': certs.sha256(self.softhsm.read_bytes())}, sort_keys=True).encode())

    def mount_args(self):
        result = []
        for source, target in self.mounts.items():
            result += ['--mount', f'type=bind,src={source},dst={target},readonly']
        return result

    def run(self, arguments, *, data=None):
        name = 'kemgate-pkcs11-check-' + uuid.uuid4().hex
        command = ['docker', 'run', '--rm', '--pull', 'never', '-i', '--name', name,
                   '--network', 'none', '--read-only', '--user', '10001:10001', '--cap-drop', 'ALL',
                   '--security-opt', 'no-new-privileges', '--memory', '192m', '--cpus', '1',
                   '--pids-limit', '32', *self.mount_args(), '--entrypoint', 'openssl', self.image, *arguments]
        try:
            result = subprocess.run(command, input=data, capture_output=True, timeout=30)
            if result.returncode or len(result.stdout) > 1024 * 1024:
                raise ValueError('PKCS#11 operation failed; check provider, token, PIN access and key capabilities')
            return result.stdout
        finally:
            subprocess.run(['docker', 'rm', '-f', name], capture_output=True, timeout=10)


class PKCS11(credentials.CredentialAdapter):
    identifier = 'openssl-pkcs11'
    def __init__(self, profile):
        self.profile = profile

    def capabilities(self):
        return {'id': self.identifier, 'state': 'software_token_pilot', 'key_sources': ['pkcs11-uri'],
                'key_export': False, 'hardware_acceptance': 'required',
                'runtime': 'pkcs11-nginx', 'public_key_algorithms': ['rsa', 'ecdsa']}

    def prepare(self, certificate, key=None, *, form='auto', chain=(), password=b'', legacy_pkcs12=False):
        if not isinstance(key, credentials.KeyReference) or key.kind != 'pkcs11' or password or legacy_pkcs12:
            raise ValueError('PKCS#11 requires a key reference and separate protected PIN file')
        key_uri(key.locator)
        bundle = credentials.decode_certificates(certificate, form)
        for data, fmt in chain:
            bundle += credentials.decode_certificates(data, fmt)
        infos = [credentials.inspect_certificate(c) for c in bundle]
        if len(bundle) > 16 or infos[0]['family'] not in {'rsa', 'ecdsa'} or infos[0]['is_ca']:
            raise ValueError('Pilot expects leaf-first RSA/ECDSA server chain; vendor algorithms need their verifier')
        return credentials.PreparedCredential(b''.join(bundle), None, 'pkcs11', infos,
                                              key_reference=key, runtime_adapter='pkcs11-nginx')

    def validate(self, prepared, *, name, ca=None, min_valid_seconds=7 * 86400):
        metadata = certs.validate_chain(prepared.fullchain, name=name, ca=ca, min_valid_seconds=min_valid_seconds)
        challenge = os.urandom(64)
        # TLS1.3 RSA authentication requires PSS, not merely a PKCS#1 signature.
        signature_options = (['-sigopt', 'rsa_padding_mode:pss', '-sigopt', 'rsa_pss_saltlen:digest']
                             if prepared.certificates[0]['family'] == 'rsa' else [])
        signature = self.profile.run(['dgst', '-sha256', '-sign', prepared.key_reference.locator,
                                     *signature_options], data=challenge)
        with tempfile.TemporaryDirectory(prefix='kemgate-key-proof-') as temp:
            public = certs.openssl('x509', '-pubkey', '-noout', data=prepared.fullchain)
            (Path(temp) / 'public').write_bytes(public)
            (Path(temp) / 'signature').write_bytes(signature)
            certs.openssl('dgst', '-sha256', '-verify', Path(temp) / 'public',
                          '-signature', Path(temp) / 'signature', *signature_options, data=challenge)
        return {**metadata, 'key_reference': prepared.key_reference.locator, 'credential_adapter': self.identifier,
                'source_format': 'pkcs11', 'runtime_adapter': 'pkcs11-nginx', 'key_possession_verified': True,
                'fullchain_sha256': certs.sha256(prepared.fullchain)}


class HandleStore(certs.Store):
    def release(self, target):
        if not isinstance(target, str) or not certs.RELEASE.fullmatch(target):
            raise ValueError('Invalid release reference')
        directory = self.path / target
        self.safe_directory(directory)
        for name in ('fullchain.pem', 'key.conf', 'metadata.json'):
            info = (directory / name).lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_gid != self.gid
                    or stat.S_IMODE(info.st_mode) & 0o027):
                raise ValueError('Unsafe handle store file')
        if (directory / 'privkey.pem').exists():
            raise ValueError('A handle store must never contain a private key file')
        return directory

    def metadata(self, target):
        directory = self.release(target)
        metadata = json.loads((directory / 'metadata.json').read_text())
        uri = key_uri(metadata['key_reference'])
        chain = credentials.read_input(directory / 'fullchain.pem')
        der = certs.openssl('x509', '-outform', 'DER', data=chain)
        public = certs.openssl('x509', '-pubkey', '-noout', data=chain)
        public_der = certs.openssl('pkey', '-pubin', '-outform', 'DER', data=public)
        if (metadata.get('runtime_adapter') != 'pkcs11-nginx'
                or metadata.get('key_possession_verified') is not True
                or certs.sha256(chain) != metadata.get('fullchain_sha256')
                or certs.sha256(der) != metadata.get('certificate_sha256')
                or certs.sha256(public_der) != metadata.get('public_key_sha256')
                or (directory / 'key.conf').read_bytes() != key_directive(uri)):
            raise ValueError('Stored certificate/handle metadata mismatch')
        return metadata

    def stage(self, cert, key, metadata):
        uri = key_uri(key.decode('ascii'))
        if metadata['key_reference'] != uri or metadata['fullchain_sha256'] != certs.sha256(cert):
            raise ValueError('Handle metadata mismatch')
        target = 'releases/' + uuid.uuid4().hex
        directory = self.path / target
        directory.mkdir(mode=0o750)
        os.chown(directory, -1, self.gid)
        directory.chmod(0o750)
        try:
            for name, data in [('fullchain.pem', cert), ('key.conf', key_directive(uri)),
                               ('metadata.json', (json.dumps(metadata, indent=2)+'\n').encode())]:
                certs.write_file(directory / name, data, 0o440, self.gid)
            certs.sync_directory(directory)
            certs.sync_directory(self.path / 'releases')
        except BaseException:
            shutil.rmtree(directory)
            raise
        return target


def key_directive(uri):
    return f'ssl_certificate_key "store:{key_uri(uri)}";\n'.encode('ascii')


def render(**options):
    config = certs.pqtls.render_gateway(cert='/certs/current/fullchain.pem', key='/certs/current/privkey.pem', **options)
    # Nginx clears most inherited environment variables in workers. The token
    # driver must reopen the same configured store after fork/reload.
    config = 'env OPENSSL_CONF;\nenv SOFTHSM2_CONF;\n' + config
    return config.replace('ssl_certificate_key "/certs/current/privkey.pem";', 'include /certs/current/key.conf;')


class NginxPKCS11(certs.Nginx):
    identifier = 'pkcs11-nginx'
    def __init__(self, store, *, profile, **kwargs):
        self.profile = profile
        super().__init__(store, **kwargs)

    def expected_keys(self):
        uri = self.store.metadata(self.store.current())['key_reference']
        return [[f'"store:{uri}"']]

    def preflight(self, *, recovering=False):
        context = super().preflight(recovering=recovering)
        details = json.loads(self.command('inspect', self.container))[0]
        mounts = {m['Destination']: m for m in details['Mounts']}
        if details['Image'] != self.profile.image or 'OPENSSL_CONF=/etc/kemgate/openssl.cnf' not in details['Config']['Env']:
            raise ValueError('Container differs from approved PKCS#11 profile')
        for source, target in self.profile.mounts.items():
            m = mounts.get(target, {})
            if m.get('Type') != 'bind' or m.get('RW') is not False or Path(m.get('Source', '/')).resolve() != source.resolve():
                raise ValueError('Provider mounts differ from approved profile')
        return {**context, 'provider_profile_sha256': self.profile.binding}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('check', 'init', 'rotate', 'recover', 'status', 'config'))
    parser.add_argument('--profile', type=Path)
    parser.add_argument('--module', default='/usr/lib/softhsm/libsofthsm2.so')
    parser.add_argument('--store', type=Path)
    parser.add_argument('--cert', type=Path)
    parser.add_argument('--chain', type=Path, action='append', default=[])
    parser.add_argument('--key-ref')
    parser.add_argument('--reader-gid', type=int, default=10001)
    parser.add_argument('--server-name')
    parser.add_argument('--ca-file', type=Path)
    parser.add_argument('--min-valid-seconds', type=int, default=7*86400)
    parser.add_argument('--container')
    parser.add_argument('--connect')
    parser.add_argument('--network', default='host')
    parser.add_argument('--client', type=Path, default=certs.ROOT/'bin/pqtls-healthcheck')
    parser.add_argument('--path', default='/')
    parser.add_argument('--status', type=int, default=200)
    parser.add_argument('--timeout', type=int, default=15)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'config':
            print(configuration(args.module), end='')
            return 0
        if args.operation != 'status' and not args.profile:
            raise ValueError('--profile is required')
        profile = Profile(args.profile) if args.profile else None
        with tempfile.TemporaryDirectory(prefix='kemgate-pkcs11-') as temp:
            ca = credentials.trust_input(credentials.read_input(args.ca_file)) if args.ca_file else None
            ca_file = None
            if ca:
                ca_file = Path(temp)/'ca.pem'; ca_file.write_bytes(ca); ca_file.chmod(0o444)
            if args.operation in {'check', 'init', 'rotate'}:
                if not args.cert or not args.key_ref or not args.server_name:
                    raise ValueError('--cert, --key-ref and --server-name are required')
                adapter = PKCS11(profile)
                prepared = adapter.prepare(credentials.read_input(args.cert), credentials.KeyReference.parse(args.key_ref),
                            chain=[(credentials.read_input(p), 'auto') for p in args.chain])
                metadata = adapter.validate(prepared, name=args.server_name, ca=ca, min_valid_seconds=args.min_valid_seconds)
            if args.operation == 'check':
                result = {'passed': True, **metadata}
            else:
                if not args.store:
                    raise ValueError('--store is required')
                store = HandleStore(args.store, reader_gid=args.reader_gid)
                with store.locked(create=args.operation == 'init'):
                    if args.operation == 'init':
                        if (store.path/'current').exists() or (store.path/'current').is_symlink() or store.journal():
                            raise ValueError('Store already initialized or requires recovery')
                        selected = store.stage(prepared.fullchain, prepared.key_reference.locator.encode(), metadata)
                        store.select(selected)
                        result = {'passed': True, 'release': selected, **metadata}
                    elif args.operation == 'status':
                        result = {'passed': True, 'pending_recovery': bool(store.journal()), **store.metadata(store.current())}
                    else:
                        if not args.container or not args.connect or not args.server_name:
                            raise ValueError('--container, --connect and --server-name are required')
                        runtime = NginxPKCS11(store, profile=profile, container=args.container, connect=args.connect,
                            server_name=args.server_name, ca_file=ca_file, network=args.network, client=args.client,
                            path=args.path, status=args.status, timeout=args.timeout)
                        context = runtime.preflight(recovering=args.operation == 'recover')
                        if args.operation == 'recover':
                            result = certs.recover(store, runtime, context)
                        else:
                            old = store.metadata(store.current())
                            if old['certificate_sha256'] == metadata['certificate_sha256'] and old['key_reference'] != metadata['key_reference']:
                                raise ValueError('Changing a key locator requires a newly issued certificate')
                            result = certs.rotate(store, runtime, context, prepared.fullchain,
                                                  prepared.key_reference.locator.encode(), metadata)
        print(json.dumps(result, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError) as exc:
        result = {'passed': False, 'error': str(exc)}
        if isinstance(exc, certs.RotationError):
            result.update(rollback_verified=exc.rollback_verified, recovery_required=not exc.rollback_verified)
        print(json.dumps(result, indent=2))
        return 2


if __name__ == '__main__':
    sys.exit(main())
