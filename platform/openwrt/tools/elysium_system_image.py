"""Seal a factory IMG for the same file's authenticated in-system upgrade path."""
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile

OFFSET = 64 * 512
CAPSULE_BYTES = 64 * 1024
DOMAIN = b'Elysium OS system image v1\0'
MAGIC = b'ELYIMG1\0'
ROOT_PAYLOAD_BYTES = 512 * 1024**2
MAX_ROOT_SLOT_BYTES = 16 * 1024**3
MAX_IMAGE_BYTES = 64 * 1024**3


def root_payload_range(layout, length, payload_bytes=ROOT_PAYLOAD_BYTES):
    root_name = 'system' if layout.get('layout') == 'elysium-single-v1-development' else 'A'
    root = layout['partitions'][root_name]
    slot_bytes = root['sectors'] * 512
    offset = root['startSector'] * 512
    capacity_limit = 2 * MAX_ROOT_SLOT_BYTES if root_name == 'system' else MAX_ROOT_SLOT_BYTES
    if (not ROOT_PAYLOAD_BYTES <= slot_bytes <= capacity_limit
            or slot_bytes % 1024**2 or offset + slot_bytes > length):
        raise ValueError('unsupported root image size')
    if (not ROOT_PAYLOAD_BYTES <= payload_bytes <= slot_bytes or payload_bytes % (1 << 20)
            or (root_name != 'system' and payload_bytes != ROOT_PAYLOAD_BYTES)):
        raise ValueError('unsupported signed root extent')
    return {'offset': offset, 'bytes': payload_bytes}


def image_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        position = 0
        while block := stream.read(128 * 1024):
            block = bytearray(block)
            start, end = max(position, OFFSET), min(position + len(block), OFFSET + CAPSULE_BYTES)
            if start < end:
                block[start-position:end-position] = bytes(end-start)
            digest.update(block)
            position += len(block)
    return digest.hexdigest()


def ranges_digest(path, ranges):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for item in ranges:
            stream.seek(item['offset'])
            remaining = item['bytes']
            while remaining:
                block = stream.read(min(remaining, 128 * 1024))
                if not block:
                    raise ValueError('truncated image payload')
                digest.update(block)
                remaining -= len(block)
    return digest.hexdigest()


def kernel_ranges(path, partition, kernel_name='vmlinuz-A'):
    """Read the builder's FAT16 file map; runtime needs no FAT mount or parser."""
    base = partition['startSector'] * 512
    bound = base + partition['sectors'] * 512
    with path.open('rb') as stream:
        def read(offset, length):
            if offset < base or length <= 0 or offset + length > bound:
                raise ValueError('FAT region outside EFI partition')
            stream.seek(offset)
            raw = stream.read(length)
            if len(raw) != length:
                raise ValueError('truncated FAT region')
            return raw
        boot = read(base, 512)
        sector = struct.unpack_from('<H', boot, 11)[0]
        cluster_sectors = boot[13]
        reserved = struct.unpack_from('<H', boot, 14)[0]
        root_entries = struct.unpack_from('<H', boot, 17)[0]
        fat_sectors = struct.unpack_from('<H', boot, 22)[0]
        if sector != 512 or not cluster_sectors or cluster_sectors & (cluster_sectors-1) or not fat_sectors or not root_entries or boot[16] != 2:
            raise ValueError('expected builder FAT16 geometry')
        cluster_bytes = sector * cluster_sectors
        fat = read(base + reserved * sector, fat_sectors * sector)
        root_offset = base + (reserved + 2 * fat_sectors) * sector
        root_bytes = ((root_entries * 32 + sector-1) // sector) * sector
        data = root_offset + root_bytes

        def chain(first):
            seen = set()
            while first < 0xfff8:
                if first < 2 or first in seen or first * 2 + 2 > len(fat) or len(seen) >= 65524:
                    raise ValueError('invalid FAT chain')
                seen.add(first)
                yield data + (first-2) * cluster_bytes
                first = struct.unpack_from('<H', fat, first * 2)[0]

        def lookup(directory, wanted):
            parts = {}
            for offset in range(0, len(directory), 32):
                row = directory[offset:offset+32]
                if row[0] == 0:
                    break
                if row[0] == 0xe5:
                    parts = {}
                    continue
                if row[11] == 15:
                    if row[0] & 64:
                        parts = {}
                    parts[row[0] & 31] = row[1:11] + row[14:26] + row[28:32]
                    continue
                name = ''.join(parts[k].decode('utf-16-le') for k in sorted(parts)).split('\0')[0].rstrip('\uffff') if parts else row[:8].decode('ascii').strip() + ('.' + row[8:11].decode('ascii').strip() if row[8:11].strip() else '')
                parts = {}
                if name.casefold() == wanted.casefold():
                    return row
            raise ValueError('kernel file not found in EFI')

        folder = lookup(read(root_offset, root_bytes), 'boot')
        if not folder[11] & 16:
            raise ValueError('boot is not a FAT directory')
        directory = b''.join(read(offset, cluster_bytes) for offset in chain(struct.unpack_from('<H', folder, 26)[0]))
        row = lookup(directory, kernel_name)
        remaining = struct.unpack_from('<I', row, 28)[0]
        if row[11] & 24 or not 0 < remaining <= 20 * 1024**2:
            raise ValueError('invalid kernel file size or type')
        result = []
        for offset in chain(struct.unpack_from('<H', row, 26)[0]):
            count = min(remaining, cluster_bytes)
            if not count:
                break
            if result and result[-1]['offset'] + result[-1]['bytes'] == offset:
                result[-1]['bytes'] += count
            else:
                result.append({'offset': offset, 'bytes': count})
            remaining -= count
        if remaining or len(result) > 256 or result != sorted(result, key=lambda item: item['offset']):
            raise ValueError('unsupported fragmented kernel map')
        return result


def seal_image(path, layout, version, counter, signing_key, expected_public, payload_bytes=ROOT_PAYLOAD_BYTES):
    key = Path(signing_key)
    attrs = key.lstat()
    if not stat.S_ISREG(attrs.st_mode) or attrs.st_nlink != 1 or attrs.st_uid != os.geteuid() or attrs.st_mode & 0o077 or not 0 < attrs.st_size <= 4096:
        raise ValueError('image signing key must be an owner-private regular file')
    public = subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER'], stderr=subprocess.PIPE)
    if len(public) != 44 or public[:12] != bytes.fromhex('302a300506032b6570032100') or public[12:] != expected_public:
        raise ValueError('image signer differs from installed update trust')
    if not 0 < counter <= 2**64-1 or not version or len(version) > 64 or any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_+' for c in version):
        raise ValueError('invalid image version or counter')
    length = path.stat().st_size
    if length > MAX_IMAGE_BYTES or min(p['startSector'] * 512 for p in layout['partitions'].values()) < OFFSET + CAPSULE_BYTES:
        raise ValueError('image has no reserved upgrade capsule gap')
    with path.open('rb') as stream:
        stream.seek(OFFSET)
        if any(stream.read(CAPSULE_BYTES)):
            raise ValueError('upgrade capsule gap is not empty')
    flavor = layout['layout']
    if flavor not in ('elysium-ab-v1-development', 'elysium-single-v1-development'):
        raise ValueError('unsupported system image layout')
    kernel = kernel_ranges(path, layout['partitions']['efi'], 'vmlinuz' if flavor == 'elysium-single-v1-development' else 'vmlinuz-A')
    root_range = root_payload_range(layout, length, payload_bytes)
    update = {'schemaVersion': 1, 'product': 'Elysium OS', 'architecture': 'x86_64',
        'layout': flavor, 'version': version, 'releaseCounter': counter,
        'configurationSchema': 2, 'development': True, 'keyId': hashlib.sha256(expected_public).hexdigest(),
        'kernel': {'bytes': sum(r['bytes'] for r in kernel), 'sha256': ranges_digest(path, kernel)},
        'rootfs': {'bytes': root_range['bytes'], 'sha256': ranges_digest(path, [root_range])}}
    if flavor == 'elysium-single-v1-development' and counter >= 1282:
        update['applicationApi'] = 1
    elif payload_bytes != ROOT_PAYLOAD_BYTES:
        raise ValueError('variable root requires the single-system application contract')
    manifest = {'schemaVersion': 1, 'imageBytes': length, 'imageSha256': image_digest(path),
        'update': update, 'kernelRanges': kernel, 'rootfsOffset': root_range['offset']}
    encoded = json.dumps(manifest, separators=(',', ':'), sort_keys=True).encode()
    if len(encoded) > CAPSULE_BYTES - 76:
        raise ValueError('image manifest exceeds reserved capsule')
    with tempfile.TemporaryDirectory(prefix='elysium-image-sign-') as temporary:
        message = Path(temporary) / 'message'
        message.write_bytes(DOMAIN + encoded)
        signature = subprocess.check_output(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(message)], stderr=subprocess.PIPE)
    if len(signature) != 64:
        raise ValueError('invalid image signature size')
    capsule = MAGIC + struct.pack('<I', len(encoded)) + signature + encoded
    with path.open('r+b') as stream:
        stream.seek(OFFSET)
        stream.write(capsule + bytes(CAPSULE_BYTES - len(capsule)))
        stream.flush()
        os.fsync(stream.fileno())
    return {'format': 'elysium-system-image-v1', 'sameFileForPeAndOnline': True,
        'manifestSha256': hashlib.sha256(encoded).hexdigest(), 'keyId': update['keyId'],
        'releaseCounter': str(counter), 'capsuleOffset': OFFSET, 'capsuleBytes': CAPSULE_BYTES,
        'signingPrivateKeyIncluded': False}
