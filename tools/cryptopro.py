#!/usr/bin/env python3
"""CryptoPro bring-up tools. No SDK, key export, trust-store import or PQ claim."""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import certificates as certificates
import credential_adapters as credentials

DOC = 'https://dss.cryptopro.ru/cpkey-cert/adminguide_nix/deploy/server.html'


def serial_number(value):
    value = value.removeprefix('0x').removeprefix('0X')
    if not re.fullmatch(r'[0-9A-Fa-f]{2,80}', value) or len(value) % 2:
        raise ValueError('Expected the certificate serial as an even-length hexadecimal value')
    return '0x' + value.upper()


def render(*, name, listen, serial, upstream):
    name = certificates.pqtls.hostname(name)
    bind = certificates.pqtls.endpoint(listen, ip_only=True)
    target = certificates.pqtls.upstream(upstream)
    if not target.startswith('http://'):
        raise ValueError('This vendor bring-up draft requires a loopback application; remote TLS needs vendor-specific verification settings')
    return f'''# CryptoPro cpnginx draft. Validate against your licensed SDK/version.
# GOST authentication/TLS does not establish ML-KEM key exchange.
# Review vendor trust/revocation settings before deployment. Source: {DOC}
worker_processes 1;
pid /tmp/kemgate-cpnginx.pid;
error_log /dev/stderr warn;
events {{ worker_connections 512; }}
http {{
    access_log off;
    server {{
        listen {bind} sspi;
        server_name {name};
        sspi_certificate {serial_number(serial)};
        location / {{
            proxy_pass {target};
            proxy_set_header Host $host;
            proxy_set_header Forwarded "";
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto https;
        }}
    }}
}}
'''


def executable(path):
    path = Path(path).absolute()
    if not path.is_file() or path.is_symlink() or not os.access(path, os.X_OK):
        raise ValueError('Vendor executable is unavailable; install the licensed SDK locally')
    return path


def doctor(root, nginx):
    # No store enumeration or import: report only executable availability/version.
    paths = {'certmgr': Path(root)/'bin/amd64/certmgr', 'csptest': Path(root)/'bin/amd64/csptest',
             'cpnginx': Path(nginx)}
    result = {name: {'present': p.is_file(), 'executable': os.access(p, os.X_OK)} for name, p in paths.items()}
    return {'state': 'vendor_acceptance_required', 'components': result,
            'sdk_available': all(v['present'] and v['executable'] for v in result.values()),
            'license_verified': False, 'gost_tls_verified': False, 'pq_key_exchange_verified': False,
            'source': DOC}


def probe(*, curl, connect, name, ca, path='/', status=200):
    """Use an explicitly selected vendor TLS curl. Its backend decides algorithms.

    This is transport evidence, not a certificate-store/serial binding proof or
    CryptoPro certification. The default Go client cannot validate GOST chains.
    """
    binary = executable(curl)
    endpoint = certificates.pqtls.endpoint(connect, ip_only=True)
    name = certificates.pqtls.hostname(name)
    host, port = endpoint.rsplit(':', 1)
    ipaddress.ip_address(host.strip('[]'))
    if not re.fullmatch(r'/[A-Za-z0-9/_.~-]*', path) or not 200 <= status <= 299:
        raise ValueError('Use a bounded literal health path and successful status')
    ca = Path(ca).resolve(strict=True)
    credentials.read_input(ca)  # Size/regular-file guard; vendor parses GOST trust.
    args = [str(binary), '--silent', '--show-error', '--noproxy', '*', '--max-time', '15',
            '--proto', '=https', '--cacert', str(ca), '--resolve', f'{name}:{port}:{host}',
            '--output', os.devnull, '--write-out', '%{http_code} %{ssl_verify_result}',
            f'https://{name}:{port}{path}']
    env = dict(os.environ)
    # curl has no --no-config option: -q must be first, preventing ~/.curlrc from
    # introducing --insecure or credentials. CLI CA also overrides env defaults.
    result = subprocess.run([args[0], '-q', *args[1:]], capture_output=True, text=True, timeout=20, env=env)
    fields = result.stdout.strip().split()
    passed = result.returncode == 0 and fields == [str(status), '0']
    version = subprocess.run([str(binary), '-q', '--version'], capture_output=True, text=True, timeout=5)
    return {'passed': passed, 'certificate_verified': passed, 'server_name': name,
            'http_status': int(fields[0]) if fields and fields[0].isdigit() else None,
            'verifier': str(binary), 'verifier_sha256': certificates.sha256(binary.read_bytes()),
            'verifier_version': version.stdout.splitlines()[0] if version.stdout else 'unknown',
            'gost_algorithm_verified': False, 'pq_key_exchange_verified': False,
            'note': 'Successful vendor transport needs negative CA/name tests and algorithm evidence before acceptance'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='operation', required=True)
    d = sub.add_parser('doctor')
    d.add_argument('--sdk-root', default='/opt/cprocsp')
    d.add_argument('--nginx', default='/opt/cprocsp/sbin/amd64/cpnginx')
    p = sub.add_parser('config')
    p.add_argument('--server-name', required=True)
    p.add_argument('--listen', default='127.0.0.1:9443')
    p.add_argument('--serial', required=True)
    p.add_argument('--upstream', required=True)
    p = sub.add_parser('probe')
    p.add_argument('--curl', required=True)
    p.add_argument('--connect', required=True)
    p.add_argument('--server-name', required=True)
    p.add_argument('--ca-file', required=True)
    p.add_argument('--path', default='/')
    p.add_argument('--status', type=int, default=200)
    args = parser.parse_args(argv)
    try:
        if args.operation == 'config':
            print(render(name=args.server_name, listen=args.listen, serial=args.serial, upstream=args.upstream), end='')
            return 0
        if args.operation == 'doctor':
            result = doctor(args.sdk_root, args.nginx)
            code = 0 if result['sdk_available'] else 2
        else:
            result = probe(curl=args.curl, connect=args.connect, name=args.server_name, ca=args.ca_file,
                           path=args.path, status=args.status)
            code = 0 if result['passed'] else 2
        print(json.dumps(result, indent=2))
        return code
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(json.dumps({'passed': False, 'error': str(exc)}))
        return 2


if __name__ == '__main__':
    sys.exit(main())
