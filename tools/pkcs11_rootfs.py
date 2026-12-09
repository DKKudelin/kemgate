"""Optional provider overlay; executed only inside the reviewed build image."""
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from build_rootfs import dependencies, package_files, command

root = Path(sys.argv[1])
files = {}
owners = package_files()
packages = set()
manifest = json.loads(Path('/build/reference-manifest.json').read_text())
selected = {'/opt/kemgate/pkcs11-provider.so', '/usr/lib/softhsm/libsofthsm2.so'}
for name in tuple(selected):
    selected.update(dependencies(subprocess.check_output(['ldd', name], text=True)))
for name in sorted(selected):
    source = Path(name)
    target = root / name.lstrip('/')
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
    target.chmod(source.stat().st_mode & 0o777 & ~0o6000)
    files[name] = hashlib.sha256(target.read_bytes()).hexdigest()
    owner = owners.get(str(source.resolve()))
    if owner:
        packages.add(owner)
    manifest['files'][name] = {'sha256': files[name], 'source_path': str(source.resolve()),
                             'source_package': owner or ('pkcs11-provider-source-1.3.0' if name.endswith('pkcs11-provider.so')
                                                        else 'openssl-source-'+manifest['source_built_openssl'])}
for source, dest in [('/build/provider/COPYING', 'pkcs11-provider-COPYING'),
                     ('/usr/share/doc/libsofthsm2/copyright', 'softhsm-copyright')]:
    target = root / 'usr/share/licenses/kemgate' / dest
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, target)
path = root / 'usr/share/kemgate/pkcs11-overlay.json'
path.parent.mkdir(parents=True, exist_ok=True)
path.write_text(json.dumps({'provider_version': '1.3.0', 'files': files,
                           'scope': 'Optional overlay; reference image OS audit does not cover this image',
                           'packages': subprocess.check_output(['dpkg-query', '-W', '-f=${binary:Package} ${Version}\n',
                                                               'libsofthsm2', 'libstdc++6', 'libgcc-s1'], text=True)}, indent=2)+'\n')
for package in sorted(packages):
    status = root/'var/lib/dpkg/status.d'/package
    status.parent.mkdir(parents=True, exist_ok=True)
    status.write_text(command('dpkg-query', '-s', package)+'\n')
    manifest['packages'][package] = {'version': command('dpkg-query', '-W', '-f=${Version}', package),
                                    'source': command('dpkg-query', '-W', '-f=${source:Package}', package),
                                    'scope': 'Only files in the manifest and copyright notices'}
    copyright_path = Path('/usr/share/doc')/package.split(':')[0]/'copyright'
    if copyright_path.is_file():
        target = root/str(copyright_path).lstrip('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(copyright_path, target)
        manifest['files'][str(copyright_path)] = {'sha256': hashlib.sha256(target.read_bytes()).hexdigest(),
                                               'source_path': str(copyright_path.resolve()), 'source_package': package}
manifest['optional_provider'] = {'name': 'pkcs11-provider', 'version': '1.3.0', 'driver': 'SoftHSM2 software-token fixture'}
(root/'usr/share/kemgate/runtime-files.json').write_text(json.dumps(manifest, indent=2)+'\n')
