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
    return json.loads(meta)


def application(file, key, app, counter, seed):
    with file.open('rb') as f:
        meta = header(f, key, b'ELYKIT1\n', b'ELYKIT1\n')
        require(meta['id'] == app and meta['repository'] == 'echoe-starely/elysium-' + app
                and meta['api'] == 1 and meta['minOs'] <= counter
                and meta['permissions'] == ['native'] and (meta['legacy'] == 0) == seed
                and f.tell() + sum(meta[k] for k in ('ui', 'service', 'legacy')) == file.stat().st_size
                and hashlib.file_digest(f, 'sha256').hexdigest() == meta['sha256'],
                'incompatible application')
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


# The previous system copies the live native apps into this fixed-size
# filesystem *before* slot growth. A separately updated World can be much
# larger than the bundled version. Allow for the 49,096,404-byte World core,
# Chat, configuration files and ext4 allocation overhead.
MIN_CARRY_BYTES = 52 * 1024**2


def check_upgrade_room(root):
    free = shutil.disk_usage(root).free
    if free < MIN_CARRY_BYTES:
        # This benchmark is independent of the runtime, CLI and shims.
        tool = root / 'usr/bin/containerd-stress'
        if tool.exists() or tool.is_symlink():
            require(tool.resolve() == tool and tool.is_file() and tool.stat().st_nlink == 1,
                    'unexpected containerd-stress path')
            tool.unlink()
            free = shutil.disk_usage(root).free
    require(free >= MIN_CARRY_BYTES,
            f'insufficient space to preserve installed applications: {free} < {MIN_CARRY_BYTES}')
    print(f'Application migration space: {free} bytes available, {MIN_CARRY_BYTES} required')


def install(root, a, key):
    image = root / 'etc/elysium/image.json'
    info = json.loads(image.read_bytes())
    version = '0.1.0-r' + str(a.counter)
    daemon = root / 'usr/sbin/elysiumd'
    shutil.copyfile(a.daemon, daemon)
    daemon.chmod(0o755)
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
    install_console(dist, console)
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
        info['bundledApps'][app] = application(kit, key, app, a.counter, False)
        if app == 'chat':
            retire_chat_adapters(root, kit, key)
        packed = old.with_suffix('.elypkg.gz')
        pack(kit, packed)
        shutil.copyfile(packed, a.output / packed.name)
    image.write_text(json.dumps(info, indent=2) + '\n')
    return info['package']


def main():
    ap = argparse.ArgumentParser()
    for path in ('base', 'factory', 'daemon', 'world-native', 'world', 'chat', 'public-key', 'signing-key', 'output'):
        ap.add_argument('--' + path, type=Path, required=True)
    ap.add_argument('--factory-sha256', required=True)
    ap.add_argument('--counter', type=int, required=True)
    a = ap.parse_args()
    out = a.output = a.output.resolve()
    require(out.is_relative_to(ROOT / '.tmp') and not out.exists(), 'unsafe output')
    require(digest(a.factory) == a.factory_sha256, 'factory input mismatch')
    key = Ed25519PublicKey.from_public_bytes(a.public_key.read_bytes())
    out.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / 'mounted'
        root.mkdir()
        ext = Path(tmp) / 'system.ext4'
        with a.base.open('rb') as f:
            meta = header(f, key, b'ELYUPD1\0', DOMAIN)
            require(meta['releaseCounter'] < a.counter and meta['layout'] == 'elysium-single-v1-development'
                    and meta['keyId'] == digest(a.public_key) and meta['kernel']['bytes'] <= 64 << 20,
                    'wrong base release')
            kernel = f.read(meta['kernel']['bytes'])
            with ext.open('wb') as dest:
                shutil.copyfileobj(f, dest, 1024**2)
        require(hashlib.sha256(kernel).hexdigest() == meta['kernel']['sha256']
                and ext.stat().st_size == meta['rootfs']['bytes'] == 512 << 20
                and digest(ext) == meta['rootfs']['sha256'], 'base payload mismatch')
        run('mount', '-o', 'loop,nodev,nosuid,noexec', ext, root)
        try:
            package = install(root, a, key)
            check_upgrade_room(root)
            subprocess.run(['fstrim', root], check=False)
        finally:
            run('umount', root)
        run('e2fsck', '-fn', ext)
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
        run('sgdisk', '-o', '-n1:2048:+64M', '-t1:ef00', '-n2:133120:+512M', '-t2:8300', source)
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
        '--manifest', manifest, '--output', factory, '--single-root', '--root-slot-mib', '640',
        '--data-mib', '1312', '--data-growth', '--configurable-install',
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
