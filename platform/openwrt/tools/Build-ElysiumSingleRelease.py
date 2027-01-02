#!/usr/bin/env python3
"""Rebuild a signed single-slot update and factory from a verified base release.

Run as root in a private mount namespace. The output directory must be new
and under the checkout's .tmp. No signing material enters the root or output.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tarfile
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from elysium_console_assets import install_console
from elysium_root_growth import geometry
from elysium_single_capacity import (
    MAX_PAYLOAD, MIB, MIN_CARRY, MIN_PAYLOAD, compact_engine, install_seed_reader,
    factory_sizes, migration_reserve, next_capacity, select_apps, version as app_version,
)

ROOT = Path(__file__).resolve().parents[3]
DOMAIN = b'Elysium OS system update v1\0'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(file):
    with file.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def run(*args):
    subprocess.run(args, check=True)


def pack(source, dest):
    with source.open('rb') as src, dest.open('wb') as dst:
        with gzip.GzipFile('', 'wb', compresslevel=6, fileobj=dst, mtime=0) as writer:
            shutil.copyfileobj(src, writer, 1024**2)


def header(stream, key, magic, domain):
    fixed = stream.read(76)
    require(len(fixed) == 76 and fixed[:8] == magic, 'invalid header')
    size, = struct.unpack_from('<I', fixed, 8)
    require(0 < size <= 4096, 'invalid metadata length')
    meta = stream.read(size)
    key.verify(fixed[12:], domain + meta)
    def unique_fields(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), 'duplicate signed metadata field')
        return obj
    return json.loads(meta, object_pairs_hook=unique_fields)


def application_meta(file, key, app, counter, seed):
    with file.open('rb') as f:
        meta = header(f, key, b'ELYKIT1\n', b'ELYKIT1\n')
        numbers = {'counter', 'api', 'minOs', 'ui', 'service', 'legacy'}
        fields = numbers | {'id', 'name', 'repository', 'version', 'sha256', 'permissions'}
        require(isinstance(meta, dict) and meta.keys() == fields
                and all(type(meta[field]) is int for field in numbers)
                and isinstance(meta['name'], str) and meta['name'].strip()
                and len(meta['name'].encode()) <= 100
                and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in meta['name'])
                and meta['id'] == app and meta['repository'] == 'echoe-starely/elysium-' + app
                and meta['api'] == 1 and 1283 <= meta['minOs'] <= counter
                and 0 < meta['counter'] <= 9007199254740991 and app_version(meta['version'])
                and 0 < meta['ui'] <= 6 * MIB and 0 < meta['service'] <= 24 * MIB
                and 0 <= meta['legacy'] <= (64 if app == 'world' else 16) * MIB
                and file.stat().st_size <= 72 * MIB
                and meta['permissions'] == ['native'] and (meta['legacy'] == 0) == seed
                and f.tell() + sum(meta[k] for k in ('ui', 'service', 'legacy')) == file.stat().st_size
                and hashlib.file_digest(f, 'sha256').hexdigest() == meta['sha256'],
                'incompatible application')
    return meta


def application(file, key, app, counter, seed):
    meta = application_meta(file, key, app, counter, seed)
    return dict(version=meta['version'], counter=meta['counter'], sha256=digest(file))


def retire_chat_adapters(root, kit, key):
    """Remove only the old OS copies when boot will install a full Chat generation."""
    with kit.open('rb') as f:
        meta = header(f, key, b'ELYKIT1\n', b'ELYKIT1\n')
        if meta['minOs'] < 1295:
            return
        payload = f.read()
    require(meta['id'] == 'chat' and meta['legacy'] > 0
            and hashlib.sha256(payload).hexdigest() == meta['sha256'], 'invalid Chat payload')
    with tarfile.open(fileobj=io.BytesIO(payload[-meta['legacy']:]), mode='r:') as tar:
        names = {m.name for m in tar if m.isfile() and m.size > 0}
    if 'chat_app_runtime.py' not in names:
        return
    require({'worker.py', 'chat_bili_daemon.py'} <= names, 'missing Chat worker')
    directory = root / 'usr/lib/elysium-chat'
    require(directory.is_dir() and directory.resolve() == directory, 'invalid Chat directory')
    # Keep the legacy generation slots, host launchers and credential vault.
    for name in ('worker', 'chat_bili_daemon', 'chat_bili_account', 'chat_bili_auth',
                 'chat_browser', 'chat_browser_login', 'chat_browser_network',
                 'chat_browser_payload', 'chat_browser_sidecar', 'chat_qq_account_reads'):
        (directory / (name + '.py')).unlink(missing_ok=True)


MIN_CARRY_BYTES = MIN_CARRY


def check_upgrade_room(root, required=MIN_CARRY_BYTES):
    free = shutil.disk_usage(root).free
    if free < required:
        tool = root / 'usr/bin/containerd-stress'
        if tool.exists() or tool.is_symlink():
            require(tool.resolve() == tool and tool.is_file() and tool.stat().st_nlink == 1,
                    'unexpected containerd-stress path')
            tool.unlink()
            free = shutil.disk_usage(root).free
    require(free >= required,
            f'insufficient space to preserve installed applications: {free} < {required}')
    print(f'Application migration space: {free} bytes available, {required} required')


def resize_payload(ext, size):
    # Only operate on the disposable, unmounted build copy.
    require(size > ext.stat().st_size, 'root payload must never shrink')
    run('e2fsck', '-pf', ext)
    with ext.open('r+b') as stream:
        stream.truncate(size)
    run('resize2fs', ext)
    run('e2fsck', '-fn', ext)
    geometry(ext, size)


def install(root, a, key, selected, scratch):
    image = root / 'etc/elysium/image.json'
    info = json.loads(image.read_bytes())
    version = '0.1.0-r' + str(a.counter)
    compact_engine(root, scratch)
    daemon = root / 'usr/sbin/elysiumd'
    shutil.copyfile(a.daemon, daemon)
    daemon.chmod(0o755)
    networkd = root / 'usr/sbin/elysium-networkd'
    require(networkd.is_file() and not networkd.is_symlink(), 'missing network service')
    with a.networkd.open('rb') as inp:
        header = inp.read(64)
    require(header.startswith(b'\x7fELF\x02\x01\x01') and header[18:20] == b'\x3e\0',
            'expected x86-64 network service')
    require(digest(a.networkd) != digest(a.daemon), 'expected distinct network service')
    shutil.copyfile(a.networkd, networkd)
    networkd.chmod(0o755)
    require(digest(networkd) == digest(a.networkd), 'network service copy mismatch')
    info['package'] = dict(name='elysiumd', version=version, architecture='x86_64',
                           filename=daemon.name, bytes=daemon.stat().st_size, sha256=digest(daemon))
    # The installed app can predate the World preparation protocol. Ship the
    # matching adapter even when rebuilding on a much older factory root.
    helper = root / 'usr/sbin/elysium-world-native'
    require(helper.is_file() and not helper.is_symlink(), 'missing World adapter')
    with a.world_native.open('rb') as inp:
        header = inp.read(64)
    require(header.startswith(b'\x7fELF\x02\x01\x01') and header[18:20] == b'\x3e\0',
            'expected x86-64 World adapter')
    shutil.copyfile(a.world_native, helper)
    helper.chmod(0o755)
    require(digest(helper) == digest(a.world_native), 'World adapter copy mismatch')
    files = ROOT / 'platform/openwrt/package/elysiumd/files'
    for unit in ('elysium-world', 'elysium-apps'):
        path = root / 'etc/init.d' / unit
        path.write_bytes((files / (unit + '.init')).read_bytes().replace(b'\r\n', b'\n'))
        path.chmod(0o755)
    start = root / 'etc/rc.d/S79elysium-apps'
    if not start.is_symlink():
        start.symlink_to('../init.d/elysium-apps')
    require(os.readlink(start) == '../init.d/elysium-apps', 'unexpected init link')
    console = root / 'usr/share/elysium/console'
    assets = console / 'assets'
    dist = ROOT / 'apps/console/dist'
    install_seed_reader(root, files)
    install_console(dist, console)
    previous = info.get('bundledApps', {})
    info['bundledApps'] = {}
    for app in ('world', 'chat'):
        seed = assets / f'seed-{app}.elypkg'
        if seed.exists():
            application(seed, key, app, a.counter, True)
            pack(seed, seed.with_suffix('.elypkg.gz'))
            seed.unlink()
        require(seed.with_suffix('.elypkg.gz').is_file(), 'missing seed')
        old = assets / f'bundle-{app}.elypkg'
        old.unlink(missing_ok=True)
        kit = getattr(a, app)
        verified = application_meta(kit, key, app, a.counter, False)
        require(verified == selected[app], 'selected application changed')
        current = dict(version=verified['version'], counter=verified['counter'], sha256=digest(kit))
        before = previous.get(app)
        if before:
            require(current == before or (app_version(current['version']) > app_version(before['version'])
                                         and current['counter'] > before['counter']),
                    f'{app} would replace a newer or different signed bundle')
        info['bundledApps'][app] = current
        if app == 'chat':
            retire_chat_adapters(root, kit, key)
        packed = old.with_suffix('.elypkg.gz')
        # Assemble the compressed inputs outside the signed filesystem.
        # The old bundles in this private copy need not coexist with the new.
        packed.unlink(missing_ok=True)
        archive = a.output / packed.name
        pack(kit, archive)
        with gzip.open(archive, 'rb') as stream:
            require(hashlib.file_digest(stream, 'sha256').hexdigest() == current['sha256'],
                    'packed application digest changed')
    image.write_text(json.dumps(info, indent=2) + '\n')
    return info['package']


def populate(ext, root, a, key, selected, scratch):
    reserve = migration_reserve(selected, a.min_carry_mib)
    marker = root / 'usr/share/elysium/variable-root-v1'
    assets = root / 'usr/share/elysium/console/assets'
    bundles = [a.output / f'bundle-{app}.elypkg.gz' for app in selected]
    installed = False
    while True:
        run('mount', '-o', 'loop,nodev,nosuid,noexec', ext, root)
        try:
            if not installed:
                # A legacy parent explicitly requires a 512 MiB signed payload.
                require(not marker.is_symlink(), 'invalid variable root marker')
                flexible = marker.is_file() and marker.read_bytes() == b'elysium-variable-root-v1\n'
                require(flexible or ext.stat().st_size == MIN_PAYLOAD, 'variable root without reader support')
                limit = a.max_payload if flexible else MIN_PAYLOAD
                package = install(root, a, key, selected, scratch)
                marker.write_bytes(b'elysium-variable-root-v1\n')
                installed = True
            block = os.statvfs(root).f_frsize
            needed = reserve + sum(((p.stat().st_size + block - 1) // block) * block for p in bundles)
            if not flexible:
                check_upgrade_room(root, needed)
            free = shutil.disk_usage(root).free
            if free >= needed:
                for archive in bundles:
                    dest = assets / archive.name
                    shutil.copyfile(archive, dest)
                    require(digest(dest) == digest(archive), 'embedded archive readback failed')
                check_upgrade_room(root, reserve)
                subprocess.run(['fstrim', root], check=False)
                return package
        finally:
            run('umount', root)
        resize_payload(ext, next_capacity(ext.stat().st_size, free, needed, limit))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--app-releases', type=Path, help='Signed local app releases (default: parent of base release folder)')
    ap.add_argument('--world', type=Path, help='Explicit signed input for an offline or reproducible build, requires --chat')
    ap.add_argument('--chat', type=Path)
    ap.add_argument('--root-slot-mib', type=int, help='Optional factory slot and payload bound in MiB (default: automatic)')
    ap.add_argument('--min-carry-mib', type=int, default=0, help='Additional lower bound on free space for migrated apps')
    for path in ('base', 'factory', 'daemon', 'networkd', 'world-native', 'public-key', 'signing-key', 'output'):
        ap.add_argument('--' + path, type=Path, required=True)
    ap.add_argument('--factory-sha256', required=True)
    ap.add_argument('--counter', type=int, required=True)
    a = ap.parse_args()
    out = a.output = a.output.resolve()
    require(out.is_relative_to(ROOT / '.tmp') and not out.exists(), 'unsafe output')
    require(1289 <= a.counter <= 2**64 - 1, 'unsupported release counter')
    require(digest(a.factory) == a.factory_sha256, 'factory input mismatch')
    key = Ed25519PublicKey.from_public_bytes(a.public_key.read_bytes())
    a.max_payload = MAX_PAYLOAD if a.root_slot_mib is None else a.root_slot_mib * MIB
    require(MIN_PAYLOAD <= a.max_payload <= MAX_PAYLOAD, 'invalid system partition capacity')
    selected = select_apps(a, lambda path, app: application_meta(path, key, app, a.counter, False))
    out.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'mounted'
        root.mkdir()
        ext = Path(tmp) / 'system.ext4'
        with a.base.open('rb') as f:
            meta = header(f, key, b'ELYUPD1\0', DOMAIN)
            require(1289 <= meta['releaseCounter'] < a.counter and meta['layout'] == 'elysium-single-v1-development'
                    and meta['product'] == 'Elysium OS' and meta['architecture'] == 'x86_64'
                    and meta['configurationSchema'] == 2 and meta.get('applicationApi') == 1
                    and meta['development'] is True and meta['schemaVersion'] == 1
                    and meta['keyId'] == digest(a.public_key) and 0 < meta['kernel']['bytes'] <= 20 << 20
                    and MIN_PAYLOAD <= meta['rootfs']['bytes'] <= a.max_payload
                    and meta['rootfs']['bytes'] % MIB == 0
                    and f.tell() + meta['kernel']['bytes'] + meta['rootfs']['bytes'] == a.base.stat().st_size,
                    'wrong base release')
            kernel = f.read(meta['kernel']['bytes'])
            with ext.open('wb') as dest:
                shutil.copyfileobj(f, dest, 1024**2)
        require(hashlib.sha256(kernel).hexdigest() == meta['kernel']['sha256']
                and ext.stat().st_size == meta['rootfs']['bytes']
                and digest(ext) == meta['rootfs']['sha256'], 'base payload mismatch')
        geometry(ext, meta['rootfs']['bytes'])
        package = populate(ext, root, a, key, selected, Path(tmp))
        run('e2fsck', '-fn', ext)
        size = ext.stat().st_size
        geometry(ext, size)
        slot_mib, data_mib = factory_sizes(size, a.root_slot_mib)
        print(f'Signed root: {size // MIB} MiB, factory system: {slot_mib} MiB, Data: {data_mib} MiB')
        meta['applicationApi'] = 1
        meta['rootfs']['bytes'] = size
        meta.update(releaseCounter=a.counter, version=package['version'])
        meta['rootfs']['sha256'] = digest(ext)
        msg = json.dumps(meta, sort_keys=True, separators=(',', ':')).encode()
        signing = serialization.load_pem_private_key(a.signing_key.read_bytes(), password=None)
        signature = signing.sign(DOMAIN + msg)
        key.verify(signature, DOMAIN + msg)
        record = b'ELYUPD1\0' + struct.pack('<I', len(msg)) + signature + msg
        (out / 'current.elyrel').write_bytes(record)
        with (out / f'Elysium-OS-x86-64-r{a.counter}-Single-Update.elyupd').open('wb') as dest:
            dest.write(record + kernel)
            with ext.open('rb') as f:
                shutil.copyfileobj(f, dest, 1024**2)
        source = out / 'base.img'
        # A factory slot can be larger than the signed filesystem. Build a
        # matching staging GPT instead of copying the factory's slot and Data
        # entries onto a shorter file. The final disk gets its own GPT below.
        with source.open('xb') as dest:
            dest.truncate((65 << 20) + ext.stat().st_size + (1 << 20))
        run('sgdisk', '-o', '-n1:2048:+64M', '-t1:ef00', f'-n2:133120:+{size // MIB}M', '-t2:8300', source)
        with a.factory.open('rb') as f, source.open('r+b') as dest:
            f.seek(1 << 20)
            dest.seek(1 << 20)
            for _ in range(64):
                block = f.read(1 << 20)
                require(len(block) == 1 << 20, 'incomplete factory ESP')
                dest.write(block)
            with ext.open('rb') as fs:
                shutil.copyfileobj(fs, dest, 1024**2)
    manifest = out / 'base.json'
    manifest.write_text(json.dumps(dict(configurationSchema=2, status='BUILT', development=True,
                                        package=package, image=dict(filename=source.name, sha256=digest(source)))))
    factory = out / ('factory-' + out.name)
    run('python3', '-B', Path(__file__).with_name('Build-ElysiumAbImage.py'),
        '--manifest', manifest, '--output', factory, '--single-root', '--root-slot-mib', str(slot_mib),
        '--data-mib', str(data_mib), '--data-growth', '--configurable-install',
        '--release-counter', str(a.counter), '--update-public-key', a.public_key)
    receipt = factory / 'image.json'
    info = json.loads(receipt.read_bytes())
    info.pop('workDirectory', None)
    img = factory / info['image']['filename']
    packed = img.with_suffix('.img.gz')
    pack(img, packed)
    info['compressedImage'] = dict(filename=packed.name, format='gzip',
                                   bytes=packed.stat().st_size, sha256=digest(packed))
    receipt.write_text(json.dumps(info, indent=2) + '\n')


if __name__ == '__main__':
    main()
