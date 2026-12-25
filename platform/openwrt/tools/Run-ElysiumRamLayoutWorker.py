"""RAM-only QEMU fixture worker. There is deliberately no physical-disk mode.

The controller verifies the payload manifest before invoking this entry point.
The migration byte engine is shared with the ordinary-file prototype.
"""
import argparse
import fcntl
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import stat
import struct
import zlib

ROOT = Path('/tmp/elysium-ram-layout')
SESSION = ROOT / 'session.json'
DEVICE = Path('/dev/vda')
SERIAL = 'elysium-ram-layout-fixture'
CAPACITY = 128035676160


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def private_path(path, regular=False):
    path = Path(path)
    if not path.is_absolute() or not path.is_relative_to(ROOT) or path.resolve() != path:
        raise ValueError('noncanonical private RAM path')
    cursor = path
    while cursor != ROOT.parent:
        info = cursor.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError('RAM files must be root-owned and not writable by others')
        cursor = cursor.parent
    if regular:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError('private single-link regular RAM file required')
    return path


def ram_context():
    rows = [line.split() for line in Path('/proc/self/mountinfo').read_text().splitlines()]
    roots = [row[row.index('-') + 1] for row in rows if row[4] == '/']
    if not roots or any(kind not in ('tmpfs', 'ramfs') for kind in roots):
        raise ValueError('worker requires the standard upgrade RAM root')
    if Path('/sys/class/block/vda/serial').read_text().strip() != SERIAL:
        raise ValueError('only the serial-identified QEMU fixture is supported')
    driver = Path('/sys/class/block/vda/device/driver').resolve().name
    if driver != 'virtio_blk' or 'QEMU' not in Path('/sys/class/dmi/id/sys_vendor').read_text():
        raise ValueError('physical hardware is unsupported by this prototype')
    keys = {Path('/sys/class/block/vda/dev').read_text().strip()}
    for child in Path('/sys/class/block').glob('vda[0-9]*'):
        if (child / 'partition').is_file():
            keys.add((child / 'dev').read_text().strip())
    mounted = [row[4] for row in rows if row[2] in keys]
    if mounted:
        raise ValueError('target disk still has mounted filesystems')
    return {'rootFilesystemTypes': roots, 'diskMounts': mounted, 'serial': SERIAL,
            'driver': driver, 'physicalWrites': False}


def open_virtual_disk(write):
    info = DEVICE.lstat()
    if not stat.S_ISBLK(info.st_mode) or info.st_uid != 0:
        raise ValueError('QEMU block node identity differs')
    flags = (os.O_RDWR if write else os.O_RDONLY) | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_EXCL
    fd = os.open(DEVICE, flags)
    try:
        if os.fstat(fd).st_rdev != info.st_rdev:
            raise ValueError('QEMU device changed during open')
        capacity = struct.unpack('<Q', fcntl.ioctl(fd, 0x80081272, bytes(8)))[0]
        sector = struct.unpack('<I', fcntl.ioctl(fd, 0x1268, bytes(4)))[0]
        if capacity != CAPACITY or sector != 512:
            raise ValueError('fixture capacity/sector size differs')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def probe_gpt(fd, core):
    primary = core.read_at(fd, 512, 512)
    size = struct.unpack_from('<I', primary, 12)[0]
    current, last = struct.unpack_from('<QQ', primary, 24)
    if (primary[:8] != b'EFI PART' or size != 92 or current != 1
            or last not in (CAPACITY // 512 - 1, core.PREFIX_BYTES // 512 - 1)
            or struct.unpack_from('<QII', primary, 72) != (2, 128, 128)):
        raise ValueError('unrecognized QEMU GPT')
    backup = core.read_at(fd, last * 512, 512)
    entries = core.read_at(fd, 1024, 16384)
    if entries != core.read_at(fd, (last - 32) * 512, 16384):
        raise ValueError('QEMU GPT copies differ')
    for header in (primary, backup):
        cleared = bytearray(header[:92])
        expected = struct.unpack_from('<I', cleared, 16)[0]
        struct.pack_into('<I', cleared, 16, 0)
        if zlib.crc32(cleared) != expected or zlib.crc32(entries) != struct.unpack_from('<I', header, 88)[0]:
            raise ValueError('QEMU GPT CRC differs')
    if (backup[:8] != b'EFI PART' or struct.unpack_from('<QQ', backup, 24) != (last, 1)
            or backup[56:72] != primary[56:72]
            or struct.unpack_from('<QII', backup, 72) != (last - 32, 128, 128)):
        raise ValueError('QEMU backup GPT identity differs')
    return {'bothHeadersAndTablesCrcVerified': True, 'lastLba': last}


def receive_exact(stream, length):
    output = bytearray()
    while len(output) < length:
        block = stream.recv(length - len(output))
        if not block:
            raise ValueError('off-disk backup connection closed early')
        output.extend(block)
    return bytes(output)


def send_backup(backup, manifest, settings, core):
    if (set(settings) != {'host', 'port', 'token', 'sessionId', 'certificateSha256'}
            or settings['host'] != '10.0.11.1' or type(settings['port']) is not int
            or not 1024 <= settings['port'] <= 65535
            or not re.fullmatch('[a-f0-9]{64}', settings['token'])
            or not re.fullmatch('[a-f0-9]{32}', settings['sessionId'])
            or not re.fullmatch('[a-f0-9]{64}', settings['certificateSha256'])):
        raise ValueError('invalid pinned off-disk backup session')
    key = bytes.fromhex(settings['token'])
    manifest_text = private_path(backup / 'backup.json', True).read_text(encoding='ascii')
    digest = hashlib.sha256(manifest_text.encode('ascii')).hexdigest()
    nonce = secrets.token_hex(16)
    envelope = {'sessionId': settings['sessionId'], 'nonce': nonce,
                'manifestText': manifest_text, 'manifestSha256': digest}
    envelope['mac'] = hmac.new(key, canonical(envelope), hashlib.sha256).hexdigest()
    encoded = canonical(envelope)
    if len(encoded) > 65536:
        raise ValueError('backup envelope exceeds bound')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
    with socket.create_connection((settings['host'], settings['port']), timeout=30) as plain:
        with context.wrap_socket(plain, server_hostname=None) as connection:
            connection.settimeout(180)
            certificate = connection.getpeercert(binary_form=True)
            if hashlib.sha256(certificate).hexdigest() != settings['certificateSha256']:
                raise ValueError('PC backup certificate pin differs; no backup bytes sent')
            connection.sendall(b'ELYRAM1\0' + struct.pack('<I', len(encoded)) + encoded)
            for region in manifest['regions']:
                source = private_path(backup / region['file'], True)
                if source.stat().st_size != region['bytes'] or core.file_hash(source) != region['sha256']:
                    raise ValueError('RAM backup changed before off-disk transfer')
                with source.open('rb') as stream:
                    for block in iter(lambda: stream.read(2 * 1024 ** 2), b''):
                        connection.sendall(block)
            size = struct.unpack('<I', receive_exact(connection, 4))[0]
            if not 0 < size <= 16384:
                raise ValueError('off-disk receipt exceeds bound')
            receipt = json.loads(receive_exact(connection, size))
    mac = receipt.pop('mac', None)
    if not isinstance(mac, str) or not hmac.compare_digest(mac, hmac.new(key, canonical(receipt), hashlib.sha256).hexdigest()):
        raise ValueError('off-disk backup receipt authentication failed')
    expected_regions = [{name: region[name] for name in ('file', 'bytes', 'sha256')} for region in manifest['regions']]
    if (receipt.get('schemaVersion') != 1 or receipt.get('status') != 'OFFDISK_BACKUP_VERIFIED'
            or receipt.get('sessionId') != settings['sessionId'] or receipt.get('nonce') != nonce
            or receipt.get('manifestSha256') != digest or receipt.get('regions') != expected_regions
            or receipt.get('persisted') is not True or receipt.get('filesFsynced') is not True):
        raise ValueError('PC did not acknowledge the exact durable backup')
    receipt['mac'] = mac
    core.persist(ROOT / 'off-disk-receipt.json', receipt)
    return receipt


def run(session):
    if (session.get('schemaVersion') != 1 or session.get('physicalWrites') is not False
            or session.get('lanInterface') != 'br-lan' or session.get('mode') not in ('probe', 'fixture')
            or session.get('action') not in ('probe', 'migrate-vm')):
        raise ValueError('only explicit RAM QEMU fixture sessions are accepted')
    context = ram_context()
    core_path = private_path(ROOT / 'payload' / 'prototype_core.py', True)
    spec = importlib.util.spec_from_file_location('prototype_core', core_path)
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    action = session['action']
    if action == 'migrate-vm' and session['mode'] != 'fixture':
        raise ValueError('migration requires explicit fixture mode')
    fd = open_virtual_disk(action == 'migrate-vm')
    try:
        gpt = probe_gpt(fd, core)
        if action == 'probe':
            return {'status': 'PASS_RAM_VM_PROBE', **context, 'gpt': gpt,
                    'capacityBytes': CAPACITY, 'exclusiveBlockClaim': True,
                    'diskWrites': False, 'migrationPerformed': False}
        layout = core.old_layout(session['oldLayout'])
        core.verify_gpt(fd, layout, True)
        minimum = core.PREFIX_BYTES + 2 * core.ROOT_BYTES + 512 * 1024 ** 2
        available = next(int(line.split()[1]) * 1024 for line in Path('/proc/meminfo').read_text().splitlines() if line.startswith('MemAvailable:'))
        space = os.statvfs(ROOT)
        if available < minimum or space.f_bavail * space.f_frsize < minimum:
            raise ValueError('insufficient available RAM for conservative migration staging')
        backup = ROOT / 'backup'
        if backup.exists():
            raise ValueError('fresh private RAM backup directory required')
        result = core.migrate_fd(fd, DEVICE, layout, backup,
                    before_write=lambda path, manifest: send_backup(path, manifest, session['offDisk'], core),
                    validate_backup=lambda path: private_path(path, True))
        return {'status': 'PASS_RAM_VM_MIGRATION', **context, 'migration': result,
                'rootFilesystemGrowthDeferredUntilBoot': True, 'physicalWrites': False}
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--session', type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    if args.session != SESSION or os.geteuid() != 0:
        raise ValueError('fixed root-owned RAM session required')
    path = private_path(SESSION, True)
    if path.stat().st_mode & 0o077 or path.stat().st_size > 65536:
        raise ValueError('private bounded RAM session required')
    try:
        result = run(json.loads(path.read_text()))
    except BaseException as error:
        result = {'status': 'FAILED_RAM_VM_WORKER', 'error': str(error), 'physicalWrites': False}
        output = ROOT / 'result.json'
        temporary = output.with_suffix('.new')
        temporary.write_text(json.dumps(result, indent=2) + '\n')
        temporary.replace(output)
        raise
    output = ROOT / 'result.json'
    temporary = output.with_suffix('.new')
    temporary.write_text(json.dumps(result, indent=2) + '\n')
    temporary.replace(output)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
