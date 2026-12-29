"""Check the declared ext4 payload before later mounted slot growth.

OpenWrt root images can contain resize-inode reserved GDT pointers rejected by
the kernel online grower (openwrt/openwrt#7729). Clear the feature and complete
its required offline e2fsck repair, without growing the signed root payload.
"""
from pathlib import Path
import os
import re
import stat
import struct
import subprocess
import uuid

ROOT_PAYLOAD_BYTES = 512 * 1024 ** 2


def inode_bitmap_padding_only(stdout, stderr):
    """Recognize make_ext4fs' sole padding defect, rejecting extra diagnostics."""
    return bool(re.fullmatch(
        r'Pass 1: Checking inodes, blocks, and sizes\n'
        r'Pass 2: Checking directory structure\n'
        r'Pass 3: Checking directory connectivity\n'
        r'Pass 4: Checking reference counts\n'
        r'Pass 5: Checking group summary information\n'
        r'Padding at end of inode bitmap is not set\. Fix\? no\n\n\n'
        r'([^\n:]+): \*{10} WARNING: Filesystem still has errors \*{10}\n\n'
        r'\1: [0-9]+/[0-9]+ files \([0-9.]+% non-contiguous\), [0-9]+/[0-9]+ blocks\n',
        stdout) and re.fullmatch(r'e2fsck [0-9]+(?:\.[0-9]+)+ \([0-9]+-[A-Za-z]+-[0-9]+\)\n', stderr))


def geometry(path, payload_bytes=ROOT_PAYLOAD_BYTES):
    metadata = path.lstat()
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
            or metadata.st_size != payload_bytes or payload_bytes % (1 << 20)
            or not ROOT_PAYLOAD_BYTES <= payload_bytes <= (32 << 30)):
        raise ValueError('root growth preparation requires a single-link file of the declared capacity')
    with path.open('rb') as stream:
        stream.seek(1024)
        superblock = stream.read(1024)
    if len(superblock) != 1024 or superblock[56:58] != b'\x53\xef':
        raise ValueError('ext4 root payload required')
    shift = struct.unpack_from('<I', superblock, 24)[0]
    if shift > 6:
        raise ValueError('invalid root block size')
    block_bytes = 1024 << shift
    blocks = struct.unpack_from('<I', superblock, 4)[0]
    if struct.unpack_from('<I', superblock, 96)[0] & 0x80:
        blocks |= struct.unpack_from('<I', superblock, 336)[0] << 32
    if blocks * block_bytes != payload_bytes:
        raise ValueError('filesystem must fill the complete declared payload')
    return {'filesystemBytes': blocks * block_bytes, 'blockBytes': block_bytes,
            'compatFeatures': struct.unpack_from('<I', superblock, 92)[0],
            'reservedGdtBlocks': struct.unpack_from('<H', superblock, 206)[0],
            'filesystemUuid': str(uuid.UUID(bytes=superblock[104:120]))}


def prepare_root_for_online_growth(path, payload_bytes=ROOT_PAYLOAD_BYTES):
    path = Path(path)
    before = geometry(path, payload_bytes)
    identity = path.lstat()
    steps = []

    def run(name, *args, allowed=(0,)):
        result = subprocess.run([str(arg) for arg in args], capture_output=True,
                                text=True, timeout=90, env={**os.environ, 'LC_ALL': 'C'})
        step = {'step': name, 'exitCode': result.returncode}
        steps.append(step)
        if (name == 'check-original' and result.returncode == 4
                and inode_bitmap_padding_only(result.stdout, result.stderr)):
            step['acceptedDiagnostic'] = 'make_ext4fs inode bitmap padding only; offline repair required'
            return
        if result.returncode not in allowed:
            raise ValueError(f'root growth preparation {name} failed: '
                             f'{result.stdout[-2000:]}{result.stderr[-1000:]}')

    # Permit only make_ext4fs' exact bitmap-padding defect before repair.
    run('check-original', 'e2fsck', '-fn', path)
    if before['compatFeatures'] & 0x10:
        run('clear-resize-inode', 'tune2fs', '-O', '^resize_inode', path)
    # Clearing the feature alone leaves reserved GDT/inode remnants. Never
    # publish that intermediate filesystem or hand it to the online grower.
    run('repair-reserved-metadata', 'e2fsck', '-fy', path, allowed=(0, 1))
    run('check-prepared', 'e2fsck', '-fn', path)
    after = geometry(path, payload_bytes)
    current = path.lstat()
    if ((identity.st_dev, identity.st_ino) != (current.st_dev, current.st_ino)
            or after['compatFeatures'] & 0x10 or after['reservedGdtBlocks'] != 0
            or after['filesystemUuid'] != before['filesystemUuid']):
        raise ValueError('root growth preparation changed identity or left reserved metadata')
    return {'status': 'PREPARED_FOR_ONLINE_GROWTH', 'before': before, 'after': after,
            'steps': steps, 'payloadBytes': payload_bytes,
            'filesystemGrownDuringBuild': False}
