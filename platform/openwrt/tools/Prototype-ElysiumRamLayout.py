"""Offline RAM-migration prototype. Accepts workspace regular-file fixtures only.

No block-device mode, installer hook, service/API, RAM handoff or filesystem
growth is provided. A completed fixture still needs a compatible runtime.
"""
import argparse
import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import uuid
import zlib

PROJECT = Path(__file__).resolve().parents[3]
FIXTURES = PROJECT / '.tmp'
SECTOR = 512
MIB = 1024 ** 2
CAPACITY = 128035676160
ROOT_BYTES = 512 * MIB
ROOT_SECTORS = 15360 * 2048
PREFIX_BYTES = 1858 * MIB
TAIL_BYTES = MIB
NAMES = ('efi', 'A', 'B', 'data')
OLD = ((2048, 131072), (133120, 1048576), (1181696, 1048576),
       (2230272, 1572864))
EFI_TYPE = 'c12a7328-f81f-11d2-ba4b-00a0c93ec93b'
LINUX_TYPE = '0fc63daf-8483-4772-8e79-3d69d8477de4'


def checked_path(path, existing=True):
    path = Path(os.path.abspath(path))
    if not path.is_relative_to(FIXTURES) or path == FIXTURES:
        raise ValueError('prototype paths must be below the workspace .tmp directory')
    cursor = path if existing else path.parent
    while cursor != PROJECT:
        info = cursor.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError('linked fixture paths are refused')
        cursor = cursor.parent
    if path.resolve(strict=existing) != path:
        raise ValueError('noncanonical fixture path')
    return path


def file_hash(path):
    with Path(path).open('rb') as stream:
        return digest_region(stream.fileno(), 0, os.fstat(stream.fileno()).st_size)


def read_at(fd, offset, length):
    result = bytearray()
    while len(result) < length:
        block = os.pread(fd, length - len(result), offset + len(result))
        if not block:
            raise ValueError('truncated fixture')
        result.extend(block)
    return bytes(result)


def write_at(fd, offset, data):
    view = memoryview(data)
    while view:
        count = os.pwrite(fd, view, offset)
        if count <= 0:
            raise OSError('short fixture write')
        view = view[count:]
        offset += count


def digest_region(fd, offset, length):
    digest = hashlib.sha256()
    while length:
        block = read_at(fd, offset, min(length, 2 * MIB))
        digest.update(block)
        offset += len(block)
        length -= len(block)
    return digest.hexdigest()


def copy_region(source_fd, source_offset, dest_fd, dest_offset, length, sparse_new=False):
    while length:
        block = read_at(source_fd, source_offset, min(length, 2 * MIB))
        if not sparse_new or block.strip(b'\0'):
            write_at(dest_fd, dest_offset, block)
        source_offset += len(block)
        dest_offset += len(block)
        length -= len(block)
    os.fsync(dest_fd)


def persist(path, value):
    temporary = path.with_name(path.name + '.new')
    with temporary.open('x', encoding='utf-8') as stream:
        json.dump(value, stream, indent=2)
        stream.write('\n')
        stream.flush()
        os.fsync(stream.fileno())
    temporary.replace(path)
    directory = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def command(*args):
    result = subprocess.run([str(arg) for arg in args], capture_output=True, timeout=60)
    if result.returncode:
        raise ValueError(f'{Path(args[0]).name} failed: {result.stderr.decode(errors="replace")[:1000]}')
    return result.stdout.decode()


def old_layout(value):
    layout = copy.deepcopy(value['layout'] if isinstance(value.get('layout'), dict) else value)
    if (set(layout) != {'schemaVersion', 'layout', 'diskGuid', 'partitions',
                        'rootImageSha256', 'development', 'bootMetadata', 'dataGrowth'}
            or type(layout.get('schemaVersion')) is not int or layout.get('schemaVersion') != 1
            or layout.get('layout') != 'elysium-ab-v1-development'
            or layout.get('bootMetadata') != 'split-env-v1' or layout.get('development') is not True
            or layout.get('dataGrowth') is not True
            or not re.fullmatch('[a-f0-9]{64}', layout.get('rootImageSha256', ''))
            or set(layout.get('partitions', {})) != set(NAMES)):
        raise ValueError('unrecognized old layout')
    ids = [layout['diskGuid']]
    for name, (start, sectors) in zip(NAMES, OLD):
        part = layout['partitions'][name]
        if set(part) != {'partuuid', 'startSector', 'sectors'} or (part['startSector'], part['sectors']) != (start, sectors):
            raise ValueError('prototype requires exactly the old 512/512/768 MiB layout')
        ids.append(part['partuuid'])
    if len(set(ids)) != 5 or any(str(uuid.UUID(value)) != value for value in ids):
        raise ValueError('distinct canonical GUIDs required')
    return layout


def geometry(layout):
    result = copy.deepcopy(layout)
    start = OLD[1][0]
    for name in ('A', 'B'):
        result['partitions'][name].update(startSector=start, sectors=ROOT_SECTORS)
        start += ROOT_SECTORS
    # Layout records the minimum filesystem size, as the existing native grower
    # expects; the actual GPT Data extent is separately computed below.
    result['partitions']['data'].update(startSector=start)
    return result


def actual_geometry(layout):
    parts = copy.deepcopy(layout['partitions'])
    end = ((CAPACITY // SECTOR - 1 - 32) // 2048) * 2048
    parts['data']['sectors'] = end - parts['data']['startSector']
    return parts


def expected_entries(layout, expanded=False):
    table = bytearray(16384)
    parts = actual_geometry(layout) if expanded else layout['partitions']
    for index, name in enumerate(NAMES):
        part = parts[name]
        entry = memoryview(table)[index * 128:(index + 1) * 128]
        entry[:16] = uuid.UUID(EFI_TYPE if index == 0 else LINUX_TYPE).bytes_le
        entry[16:32] = uuid.UUID(part['partuuid']).bytes_le
        struct.pack_into('<QQ', entry, 32, part['startSector'], part['startSector'] + part['sectors'] - 1)
        label = f'Elysium-{name}'.encode('utf-16-le')
        entry[56:56 + len(label)] = label
    return bytes(table)


def header(layout, last, backup=False, expanded=False):
    result = bytearray(SECTOR)
    result[:8] = b'EFI PART'
    struct.pack_into('<IIIIQQQQ', result, 8, 0x10000, 92, 0, 0,
                     last if backup else 1, 1 if backup else last, 34, last - 33)
    result[56:72] = uuid.UUID(layout['diskGuid']).bytes_le
    struct.pack_into('<QIII', result, 72, last - 32 if backup else 2, 128, 128,
                     zlib.crc32(expected_entries(layout, expanded)))
    struct.pack_into('<I', result, 16, zlib.crc32(result[:92]))
    return bytes(result)


def verify_gpt(fd, layout, allow_factory=False, expanded=False):
    primary = read_at(fd, SECTOR, SECTOR)
    last = struct.unpack_from('<Q', primary, 32)[0]
    allowed = {CAPACITY // SECTOR - 1}
    if allow_factory:
        allowed.add(PREFIX_BYTES // SECTOR - 1)
    if last not in allowed or primary != header(layout, last, expanded=expanded):
        raise ValueError('primary GPT header/CRC/geometry differs from known layout')
    entries = expected_entries(layout, expanded)
    if read_at(fd, 2 * SECTOR, len(entries)) != entries:
        raise ValueError('primary GPT table/CRC/identity differs')
    if (read_at(fd, (last - 32) * SECTOR, len(entries)) != entries
            or read_at(fd, last * SECTOR, SECTOR) != header(layout, last, True, expanded)):
        raise ValueError('backup GPT table/header/CRC differs')
    mbr = read_at(fd, 0, SECTOR)
    if (mbr[510:] != b'\x55\xaa' or mbr[450] != 0xee
            or struct.unpack_from('<II', mbr, 454) != (1, min(last, 0xffffffff))
            or any(mbr[462:510])):
        raise ValueError('protective MBR differs')
    return {'lastLba': last, 'bothTablesVerified': True, 'diskGuid': layout['diskGuid']}


def open_fixture(path, write=True):
    path = checked_path(path)
    fd = os.open(path, (os.O_RDWR if write else os.O_RDONLY) | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size != CAPACITY or info.st_nlink != 1:
            raise ValueError('only a single-link regular fixture of exactly 128035676160 bytes is accepted')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def inspect(path, layout):
    fd = open_fixture(path, write=False)
    try:
        return {'status': 'INSPECTED_FIXTURE_ONLY', 'capacityBytes': CAPACITY,
                'oldGpt': verify_gpt(fd, layout, True), 'targetLayout': geometry(layout),
                'actualGeometry': actual_geometry(geometry(layout)),
                'rootFilesystemGrowthImplemented': False, 'physicalDevicesAccepted': False}
    finally:
        os.close(fd)


def ext4_super(fd, start):
    data = read_at(fd, start + 1024, 1024)
    if data[56:58] != b'\x53\xef':
        raise ValueError('ext4 filesystem required')
    block = 1024 << struct.unpack_from('<I', data, 24)[0]
    return data, block, struct.unpack_from('<I', data, 4)[0] * block


def root_patch(path, layout, name, old, source_fd, source_offset):
    with path.open('r+b') as stream:
        sb, block_size, length = ext4_super(stream.fileno(), 0)
    if length != ROOT_BYTES or block_size != 4096 or struct.unpack_from('<III', sb, 92) != (0x1c, 0x42, 0x13):
        raise ValueError('prototype requires the pinned 512 MiB root ext4 feature set')
    command('e2fsck', '-fn', path)
    original = command('debugfs', '-R', 'cat /etc/elysium/ab-layout.json', path)
    if json.loads(original) != old:
        raise ValueError('root layout differs from the old GPT identity')
    info = command('debugfs', '-R', 'stat /etc/elysium/ab-layout.json', path)
    if 'Type: regular' not in info or not re.search(r'\bLinks:\s+1\b', info):
        raise ValueError('root layout must be a single-link regular file')
    size = int(re.search(r'\bSize:\s+(\d+)', info).group(1))
    blocks = [int(value) for value in command('debugfs', '-R', 'blocks /etc/elysium/ab-layout.json', path).split()]
    if len(blocks) != 1 or not 0 < size <= block_size or len(original.encode()) != size:
        raise ValueError('only a single existing layout data block may be patched')
    allowed = {blocks[0]: 'layout-json'}
    for line in command('dumpe2fs', '-g', path).splitlines():
        fields = line.split(':')
        if len(fields) != 7 or not fields[0].isdigit():
            continue
        for kind, value in zip(('ext4-superblock', 'ext4-group-descriptors'), fields[2:4]):
            if value == '-1':
                continue
            bounds = [int(number) for number in value.split('-')]
            for block in range(bounds[0], bounds[-1] + 1):
                allowed[block] = kind
    journal = command('debugfs', '-R', 'blocks <8>', path).split()
    if journal:
        allowed[int(journal[0])] = 'ext4-journal-superblock'
    encoded = json.dumps(layout, separators=(',', ':')).encode()
    if len(encoded) > size:
        raise ValueError('new layout exceeds the existing layout inode size')
    with path.open('r+b') as stream:
        write_at(stream.fileno(), blocks[0] * block_size, encoded + b' ' * (size - len(encoded)))
        os.fsync(stream.fileno())
    command('tune2fs', '-U', layout['partitions'][name]['partuuid'], path)
    command('e2fsck', '-fn', path)
    if json.loads(command('debugfs', '-R', 'cat /etc/elysium/ab-layout.json', path)) != layout:
        raise ValueError('patched layout readback differs')
    masked_before, masked_after = hashlib.sha256(), hashlib.sha256()
    changed = []
    with path.open('rb') as stream:
        patched_fd = stream.fileno()
        # Read in bounded batches; every block is still compared, including all
        # bytes outside the explicit layout/superblock/UUID metadata allowlist.
        for offset in range(0, ROOT_BYTES, 2 * MIB):
            length = min(2 * MIB, ROOT_BYTES - offset)
            before = read_at(source_fd, source_offset + offset, length)
            after = read_at(patched_fd, offset, length)
            first = offset // block_size
            last = (offset + length) // block_size
            if before != after:
                for index in range(first, last):
                    start = (index - first) * block_size
                    left = before[start:start + block_size]
                    right = after[start:start + block_size]
                    if left == right:
                        continue
                    if index not in allowed:
                        raise ValueError(f'root payload changed outside layout/UUID metadata: block {index}')
                    changed.append({'block': index, 'kind': allowed[index],
                                    'beforeSha256': hashlib.sha256(left).hexdigest(),
                                    'afterSha256': hashlib.sha256(right).hexdigest()})
            cursor = 0
            for index in sorted(block for block in allowed if first <= block < last):
                end = (index - first) * block_size
                masked_before.update(before[cursor:end])
                masked_after.update(after[cursor:end])
                cursor = end + block_size
            masked_before.update(before[cursor:])
            masked_after.update(after[cursor:])
        new_sb, _, _ = ext4_super(patched_fd, 0)
    if masked_before.digest() != masked_after.digest() or new_sb[104:120] != uuid.UUID(layout['partitions'][name]['partuuid']).bytes:
        raise ValueError('root byte identity or filesystem UUID differs')
    return {'filesystemBytes': ROOT_BYTES, 'partitionCapacityBytes': ROOT_SECTORS * SECTOR,
            'rootFilesystemGrown': False, 'filesystemUuid': str(uuid.UUID(bytes=new_sb[104:120])),
            'unchangedOtherBytesSha256': masked_after.hexdigest(), 'changedBlocks': changed,
            'patchedPayloadSha256': file_hash(path)}


def restore_regions(fd, backup, manifest, validate_backup=checked_path):
    for item in manifest['regions']:
        source = validate_backup(backup / item['file'])
        info = source.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_size != item['bytes'] or file_hash(source) != item['sha256']):
            raise ValueError('rollback backup digest differs')
    for item in manifest['regions']:
        with (backup / item['file']).open('rb') as stream:
            copy_region(stream.fileno(), 0, fd, item['offset'], item['bytes'])
        if digest_region(fd, item['offset'], item['bytes']) != item['sha256']:
            raise ValueError('rollback readback differs')


def restore_fixture(path, backup):
    path, backup = checked_path(path), checked_path(backup)
    manifest = json.loads(checked_path(backup / 'backup.json').read_text())
    layout = old_layout(manifest['oldLayout'])
    regions = [(item['file'], item['offset'], item['bytes']) for item in manifest['regions']]
    if regions != [('occupied-prefix.bin', 0, PREFIX_BYTES),
                   ('physical-tail.bin', CAPACITY - TAIL_BYTES, TAIL_BYTES)]:
        raise ValueError('unrecognized recovery regions')
    fd = open_fixture(path)
    try:
        info = os.fstat(fd)
        if (manifest['fixturePath'] != str(path) or manifest['capacityBytes'] != info.st_size
                or manifest['device'] != info.st_dev or manifest['inode'] != info.st_ino):
            raise ValueError('recovery fixture identity differs')
        restore_regions(fd, backup, manifest)
        verify_gpt(fd, layout, True)
        result = {'status': 'PASS_FIXTURE_OCCUPIED_REGIONS_RESTORED',
                  'physicalDevicesUsed': False, 'restoredRegions': regions,
                  'unallocatedDestinationCopiesMayRemain': True}
        persist(backup / 'manual-restore-result.json', result)
        return result
    finally:
        os.close(fd)


def apply_fixture(path, layout, backup, fail_after=None):
    path = checked_path(path)
    backup = checked_path(backup, existing=False)
    if backup.exists() or backup == path or path.is_relative_to(backup):
        raise ValueError('new separate off-virtual-disk backup directory required')
    if shutil.disk_usage(backup.parent).free < PREFIX_BYTES + TAIL_BYTES + 2 * ROOT_BYTES + 10 * 1024 ** 3:
        raise ValueError('insufficient host backup/staging reserve')
    for tool in ('debugfs', 'dumpe2fs', 'tune2fs', 'e2fsck'):
        if not shutil.which(tool):
            raise ValueError(f'required offline fixture tool unavailable: {tool}')
    fd = open_fixture(path)
    try:
        return migrate_fd(fd, path, layout, backup, fail_after)
    finally:
        os.close(fd)


def migrate_fd(fd, path, layout, backup, fail_after=None, before_write=None,
               validate_backup=checked_path):
    """Bounded byte engine; callers must hold an exclusively validated fixture.

    The file CLI gates above remain mandatory. The separate RAM caller may
    supply only its serial-identified QEMU disk after proving tmpfs/no mounts.
    """
    wrote = False
    manifest = None
    state = {'status': 'RUNNING_FIXTURE_ONLY', 'events': [], 'physicalDeviceWrites': False}
    try:
        old_gpt = verify_gpt(fd, layout, True)
        next_layout = geometry(layout)
        # Data must be a clean fixed-size filesystem. Its complete bytes are cloned.
        data_part = layout['partitions']['data']
        data_sb, _, data_bytes = ext4_super(fd, data_part['startSector'] * SECTOR)
        if (data_bytes != 768 * MIB or data_sb[104:120] != uuid.UUID(data_part['partuuid']).bytes
                or struct.unpack_from('<H', data_sb, 58)[0] != 1
                or struct.unpack_from('<I', data_sb, 96)[0] & 4):
            raise ValueError('Data filesystem identity/size differs')
        backup.mkdir()
        info = os.fstat(fd)
        manifest = {'schemaVersion': 1, 'fixturePath': str(path), 'device': info.st_dev,
                    'inode': info.st_ino, 'capacityBytes': CAPACITY, 'oldLayout': layout,
                    'targetKind': 'virtual-block-device' if stat.S_ISBLK(info.st_mode) else 'workspace-file',
                    'oldGpt': old_gpt, 'targetLayout': next_layout,
                    'actualGeometry': actual_geometry(next_layout),
                    'offTargetVirtualDisk': True, 'regions': []}
        for filename, offset, length in (('occupied-prefix.bin', 0, PREFIX_BYTES),
                                          ('physical-tail.bin', CAPACITY - TAIL_BYTES, TAIL_BYTES)):
            with (backup / filename).open('xb') as stream:
                stream.truncate(length)
                copy_region(fd, offset, stream.fileno(), 0, length, True)
            digest = file_hash(backup / filename)
            if digest != digest_region(fd, offset, length):
                raise ValueError('off-target backup readback differs')
            manifest['regions'].append({'file': filename, 'offset': offset, 'bytes': length, 'sha256': digest})
        persist(backup / 'backup.json', manifest)
        state['backupManifestSha256'] = file_hash(backup / 'backup.json')
        efi = layout['partitions']['efi']
        efi_sha = digest_region(fd, efi['startSector'] * SECTOR, efi['sectors'] * SECTOR)
        data_sha = digest_region(fd, data_part['startSector'] * SECTOR, 768 * MIB)
        persist(backup / 'target-layout.json', next_layout)
        roots = {}
        with (backup / 'occupied-prefix.bin').open('rb') as original:
            for name in ('A', 'B'):
                offset = layout['partitions'][name]['startSector'] * SECTOR
                root = backup / f'root-{name}.img'
                with root.open('xb') as output:
                    output.truncate(ROOT_BYTES)
                    copy_region(original.fileno(), offset, output.fileno(), 0, ROOT_BYTES, True)
                if file_hash(root) != digest_region(original.fileno(), offset, ROOT_BYTES):
                    raise ValueError('root staging copy differs')
                roots[name] = root_patch(root, next_layout, name, layout, original.fileno(), offset)
            def stage(name):
                state['events'].append(name)
                persist(backup / 'result.json', state)
                if fail_after == name:
                    raise RuntimeError(f'injected fixture failure after {name}')
            if before_write is not None:
                # A verified host durability acknowledgement must precede the
                # first byte written to the target, including Data relocation.
                state['offDiskBackupReceipt'] = before_write(backup, manifest)
                persist(backup / 'result.json', state)
            wrote = True
            copy_region(original.fileno(), data_part['startSector'] * SECTOR, fd,
                        next_layout['partitions']['data']['startSector'] * SECTOR, 768 * MIB)
            if digest_region(fd, next_layout['partitions']['data']['startSector'] * SECTOR, 768 * MIB) != data_sha:
                raise ValueError('relocated Data bytes differ')
            stage('data-copied')
            for name in ('B', 'A'):
                with (backup / f'root-{name}.img').open('rb') as root:
                    dest = next_layout['partitions'][name]['startSector'] * SECTOR
                    copy_region(root.fileno(), 0, fd, dest, ROOT_BYTES)
                if digest_region(fd, dest, ROOT_BYTES) != roots[name]['patchedPayloadSha256']:
                    raise ValueError('root target readback differs')
                stage(f'root-{name}-copied')
        # GPT commit follows every payload copy and its durable readback.
        last = CAPACITY // SECTOR - 1
        entries = expected_entries(next_layout, expanded=True)
        write_at(fd, (last - 32) * SECTOR, entries + header(next_layout, last, True, True))
        os.fsync(fd)
        if read_at(fd, (last - 32) * SECTOR, len(entries) + SECTOR) != entries + header(next_layout, last, True, True):
            raise ValueError('new backup GPT readback differs')
        stage('backup-gpt-committed')
        write_at(fd, 2 * SECTOR, entries)
        write_at(fd, SECTOR, header(next_layout, last, expanded=True))
        protective = bytearray(read_at(fd, 0, SECTOR))
        struct.pack_into('<I', protective, 458, min(last, 0xffffffff))
        write_at(fd, 0, protective)
        os.fsync(fd)
        stage('primary-gpt-committed')
        new_gpt = verify_gpt(fd, next_layout, expanded=True)
        if digest_region(fd, efi['startSector'] * SECTOR, efi['sectors'] * SECTOR) != efi_sha:
            raise ValueError('EFI bytes changed')
        if digest_region(fd, next_layout['partitions']['data']['startSector'] * SECTOR, 768 * MIB) != data_sha:
            raise ValueError('Data changed after GPT commit')
        state.update(status='PASS_FIXTURE_LAYOUT_MIGRATED', targetLayout=next_layout,
                     actualGeometry=actual_geometry(next_layout), roots=roots,
                     gpt=new_gpt, efiUnchangedSha256=efi_sha, dataUnchangedSha256=data_sha,
                     dataFilesystemBytes=768 * MIB, dataFilesystemGrown=False,
                     rootFilesystemGrowthImplemented=False, ramHandoffImplemented=False,
                     productMigrationImplemented=False, powerLossAtomic=False)
        persist(backup / 'result.json', state)
        return state
    except BaseException as error:
        state['error'] = str(error)
        if wrote and manifest:
            try:
                restore_regions(fd, backup, manifest, validate_backup)
                verify_gpt(fd, layout, True)
                state['status'] = 'FAILED_FIXTURE_ROLLED_BACK'
            except BaseException as recovery_error:
                state['status'] = 'FAILED_FIXTURE_RECOVERY_REQUIRED'
                state['recoveryError'] = str(recovery_error)
                persist(backup / 'result.json', state)
                raise
        else:
            state['status'] = 'REFUSED_BEFORE_TARGET_WRITE'
        if backup.exists():
            persist(backup / 'result.json', state)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('inspect', 'apply-fixture', 'restore-fixture'))
    parser.add_argument('--fixture', type=Path, required=True)
    parser.add_argument('--old-layout', type=Path)
    parser.add_argument('--off-target-backup', type=Path)
    parser.add_argument('--inject-failure-after', choices=('data-copied', 'root-B-copied',
                        'root-A-copied', 'backup-gpt-committed', 'primary-gpt-committed'))
    args = parser.parse_args()
    if args.action == 'restore-fixture':
        if not args.off_target_backup:
            parser.error('restore-fixture requires --off-target-backup')
        result = restore_fixture(args.fixture, args.off_target_backup)
    else:
        if not args.old_layout:
            parser.error('inspect/apply-fixture require --old-layout')
        layout = old_layout(json.loads(checked_path(args.old_layout).read_text()))
        if args.action == 'inspect':
            result = inspect(args.fixture, layout)
        else:
            if not args.off_target_backup:
                parser.error('apply-fixture requires --off-target-backup')
            result = apply_fixture(args.fixture, layout, args.off_target_backup, args.inject_failure_after)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
