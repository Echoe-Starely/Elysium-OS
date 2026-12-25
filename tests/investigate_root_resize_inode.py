"""Unmounted 512 MiB root-file investigation; no loop devices or mounts."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess


def run(case, label, *args, allowed=(0,)):
    result = subprocess.run([str(value) for value in args], capture_output=True, timeout=90)
    (case / (label + '.txt')).write_bytes(result.stdout + result.stderr)
    if result.returncode not in allowed:
        raise RuntimeError(f'{label} exited {result.returncode}')
    return result.stdout.decode(errors='replace'), result.returncode


def facts(path):
    with path.open('rb') as stream:
        stream.seek(1024); sb = stream.read(1024)
    return {'bytes': path.stat().st_size, 'blocks': struct.unpack_from('<I', sb, 4)[0],
            'blockSize': 1024 << struct.unpack_from('<I', sb, 24)[0],
            'compatFeatures': struct.unpack_from('<I', sb, 92)[0],
            'reservedGdtBlocks': struct.unpack_from('<H', sb, 206)[0],
            'inodesPerGroup': struct.unpack_from('<I', sb, 40)[0],
            'inodeSize': struct.unpack_from('<H', sb, 88)[0]}


def clone(source, target):
    with source.open('rb') as stream, target.open('xb') as output:
        while block := stream.read(2 * 1024 ** 2):
            if block.strip(b'\0'): output.write(block)
            else: output.seek(len(block), 1)
        output.truncate(source.stat().st_size)


def metadata_blocks(case, path, label):
    sb = facts(path); block_size = sb['blockSize']
    group, _ = run(case, label + '-groups', 'dumpe2fs', '-g', path)
    allowed = set()
    for line in group.splitlines():
        values = line.split(':')
        if len(values) != 7 or not values[0].isdigit(): continue
        for value in values[2:6]:
            if value == '-1': continue
            bounds = [int(item) for item in value.split('-')]
            allowed.update(range(bounds[0], bounds[-1] + 1))
        start = int(values[6]); count = sb['inodesPerGroup'] * sb['inodeSize'] // block_size
        allowed.update(range(start, start + count))
    blocks, _ = run(case, label + '-resize-inode-blocks', 'debugfs', '-R', 'blocks <7>', path)
    allowed.update(int(value) for value in blocks.split())
    return allowed


def compare(source, target, allowed):
    left, right = hashlib.sha256(), hashlib.sha256(); changed = []
    with source.open('rb') as original, target.open('rb') as updated:
        index = 0
        while before := original.read(1024 ** 2):
            after = updated.read(len(before))
            for offset in range(0, len(before), 4096):
                first, second = before[offset:offset + 4096], after[offset:offset + 4096]
                if first != second:
                    if index not in allowed: raise AssertionError(f'nonmetadata block changed: {index}')
                    changed.append(index)
                if index not in allowed: left.update(first); right.update(second)
                index += 1
    if left.digest() != right.digest(): raise AssertionError('nonmetadata root bytes differ')
    return {'unchangedNonmetadataSha256': left.hexdigest(), 'changedMetadataBlocks': changed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', type=Path, required=True)
    args = parser.parse_args(); case = args.case
    result = {'status': 'RUNNING_UNMOUNTED_FILES_ONLY', 'rootCapacityBytes': 512 * 1024 ** 2,
              'mountsPerformed': False, 'loopDevicesUsed': False, 'candidates': {}}
    for slot in ('A', 'B'):
        original = case / f'source-{slot}.img'
        before = facts(original)
        if before['bytes'] != 512 * 1024 ** 2 or before['blocks'] != 131072:
            raise AssertionError('root source must remain the pinned 512 MiB')
        run(case, f'{slot}-baseline-fsck', 'e2fsck', '-fn', original)
        run(case, f'{slot}-baseline-header', 'dumpe2fs', '-h', original)
        run(case, f'{slot}-baseline-inode7', 'debugfs', '-R', 'stat <7>', original)
        metadata = metadata_blocks(case, original, f'{slot}-baseline')
        if slot == 'A':
            only = case / 'fsck-only-A.img'; clone(original, only)
            _, code = run(case, 'A-fsck-only-fix', 'e2fsck', '-fy', only, allowed=(0, 1))
            run(case, 'A-fsck-only-clean', 'e2fsck', '-fn', only)
            result['candidates']['fsckOnlyA'] = {'fsckExit': code, 'before': before,
                     'after': facts(only), **compare(original, only, metadata)}
        repaired = case / f'prepared-{slot}.img'; clone(original, repaired)
        run(case, f'{slot}-clear-resize-inode', 'tune2fs', '-O', '^resize_inode', repaired)
        _, code = run(case, f'{slot}-clear-fix-fsck', 'e2fsck', '-fy', repaired, allowed=(0, 1))
        run(case, f'{slot}-clear-clean-fsck', 'e2fsck', '-fn', repaired)
        run(case, f'{slot}-prepared-header', 'dumpe2fs', '-h', repaired)
        run(case, f'{slot}-prepared-inode7', 'debugfs', '-R', 'stat <7>', repaired)
        after = facts(repaired)
        if after['bytes'] != before['bytes'] or after['blocks'] != before['blocks'] or after['reservedGdtBlocks'] != 0 or after['compatFeatures'] & 0x10:
            raise AssertionError('preparation must clear resize inode AND reserved GDT while remaining 512 MiB')
        # A same-size request proves no hidden capacity change is required by preparation.
        run(case, f'{slot}-same-size-resize', 'resize2fs', repaired, '131072')
        result['candidates'][f'prepared{slot}'] = {'fsckExit': code, 'before': before,
                 'after': after, **compare(original, repaired, metadata)}
    result['status'] = 'PASS_512MIB_OFFLINE_METADATA_PREPARATION_PENDING_VM_GROWTH'
    (case / 'offline-result.json').write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__': main()
