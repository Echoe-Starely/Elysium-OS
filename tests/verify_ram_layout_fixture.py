"""Exercise the regular-file RAM migration prototype; never accepts a device."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('ram_layout', PROJECT / 'platform/openwrt/tools/Prototype-ElysiumRamLayout.py')
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


def check(value, message):
    if not value:
        raise AssertionError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', type=Path, required=True)
    parser.add_argument('--base-manifest', type=Path, required=True)
    args = parser.parse_args()
    case = worker.checked_path(args.case)
    image = worker.checked_path(case / 'virtual-target.img')
    manifest_path = worker.checked_path(args.base_manifest)
    manifest = json.loads(manifest_path.read_text())
    source = worker.checked_path(manifest_path.parent / manifest['image']['filename'])
    check(source.stat().st_size == worker.PREFIX_BYTES, 'wrong old source length')
    source_before = worker.file_hash(source)
    check(source_before == manifest['image']['sha256'], 'protected source digest differs')
    old = worker.old_layout(manifest)
    next_layout = worker.geometry(old)
    worker.persist(case / 'old-layout.json', old)
    report = {'status': 'RUNNING', 'checks': [], 'sourceBeforeSha256': source_before,
              'sourceImage': str(source), 'physicalDevicesUsed': False,
              'targetCapacityBytes': worker.CAPACITY}
    target = worker.open_fixture(image)
    try:
        with source.open('rb') as stream:
            worker.copy_region(stream.fileno(), 0, target, 0, worker.PREFIX_BYTES)
        worker.verify_gpt(target, old, True)
        report['checks'].append('old 512/512/768 MiB GPT copies verified on exact 128035676160-byte virtual disk')
        # Seed actual ext4 files so preservation is demonstrated with nonempty Data/configuration.
        for name in ('A', 'B', 'data'):
            part = old['partitions'][name]
            length = part['sectors'] * 512
            part_file = case / f'seed-{name}.img'
            with part_file.open('xb') as output:
                output.truncate(length)
                worker.copy_region(target, part['startSector'] * 512, output.fileno(), 0, length, True)
            marker = case / f'marker-{name}.txt'
            marker.write_text(f'preserved-{name}-configuration-and-data\n' * 257)
            destination = '/migration-data-marker' if name == 'data' else '/etc/config/migration_fixture'
            worker.command('debugfs', '-w', '-R', f'write {marker} {destination}', part_file)
            check(worker.command('debugfs', '-R', f'cat {destination}', part_file) == marker.read_text(), 'marker write differs')
            worker.command('e2fsck', '-fn', part_file)
            with part_file.open('rb') as stream:
                worker.copy_region(stream.fileno(), 0, target, part['startSector'] * 512, length)
            part_file.unlink()
        # Test Data movement independently, before any root remapping or layout edits.
        old_data = old['partitions']['data']['startSector'] * 512
        new_data = next_layout['partitions']['data']['startSector'] * 512
        data_length = 768 * worker.MIB
        data_sha = worker.digest_region(target, old_data, data_length)
        root_hashes = {name: worker.digest_region(target, old['partitions'][name]['startSector'] * 512, worker.ROOT_BYTES) for name in ('A', 'B')}
        worker.copy_region(target, old_data, target, new_data, data_length)
        check(worker.digest_region(target, new_data, data_length) == data_sha, 'independent Data relocation differs')
        for name in ('A', 'B'):
            check(worker.digest_region(target, old['partitions'][name]['startSector'] * 512, worker.ROOT_BYTES) == root_hashes[name], 'Data movement changed an old root')
        worker.verify_gpt(target, old, True)
        report['checks'].append('nonempty Data cloned byte-for-byte to new high offset before root remapping; old roots/GPT untouched')
        report['independentDataSha256'] = data_sha
        worker.persist(case / 'data-first-proof.json', {'status': 'PASS', 'dataSha256': data_sha,
                       'oldDataOffset': old_data, 'newDataOffset': new_data, 'bytes': data_length,
                       'oldRootsUnchanged': root_hashes, 'gptUnchanged': True})
        prefix_before = worker.digest_region(target, 0, worker.PREFIX_BYTES)
        tail_before = worker.digest_region(target, worker.CAPACITY - worker.TAIL_BYTES, worker.TAIL_BYTES)
        original_header = worker.read_at(target, 512, 512)
        damaged = bytearray(original_header)
        damaged[16] ^= 1
        worker.write_at(target, 512, damaged)
        try:
            worker.verify_gpt(target, old, True)
        except ValueError:
            report['checks'].append('corrupt primary GPT CRC refused')
        else:
            raise AssertionError('corrupt GPT accepted')
        worker.write_at(target, 512, original_header)
        os.fsync(target)
    finally:
        os.close(target)
    for bad_path in (Path('/dev/null'), case / 'linked-target.img'):
        if bad_path.name == 'linked-target.img':
            bad_path.symlink_to(image)
        try:
            worker.open_fixture(bad_path)
        except ValueError:
            report['checks'].append(f'device/path refusal: {bad_path.name}')
        else:
            raise AssertionError('unsafe fixture target accepted')
        if bad_path.is_symlink():
            bad_path.unlink()
    failure = case / 'rollback-check'
    try:
        worker.apply_fixture(image, old, failure, 'primary-gpt-committed')
    except RuntimeError as error:
        check('injected fixture failure' in str(error), 'unexpected fixture failure')
    else:
        raise AssertionError('injected failure did not occur')
    fd = worker.open_fixture(image, write=False)
    try:
        check(worker.digest_region(fd, 0, worker.PREFIX_BYTES) == prefix_before, 'rollback prefix differs')
        check(worker.digest_region(fd, worker.CAPACITY - worker.TAIL_BYTES, worker.TAIL_BYTES) == tail_before, 'rollback tail differs')
        worker.verify_gpt(fd, old, True)
    finally:
        os.close(fd)
    rollback = json.loads((failure / 'result.json').read_text())
    check(rollback['status'] == 'FAILED_FIXTURE_ROLLED_BACK', 'rollback status differs')
    report['checks'].append('injected failure after primary GPT commit restored complete occupied prefix and physical tail; both old GPT copies valid')
    result = worker.apply_fixture(image, old, case / 'migration')
    check(result['status'] == 'PASS_FIXTURE_LAYOUT_MIGRATED', 'migration failed')
    check(result['dataUnchangedSha256'] == data_sha, 'final Data payload differs')
    for name in ('A', 'B'):
        check(result['roots'][name]['filesystemBytes'] == worker.ROOT_BYTES, 'root filesystem unexpectedly grown')
        check(result['roots'][name]['partitionCapacityBytes'] == 15360 * worker.MIB, 'new root capacity differs')
    report['checks'].append('complete migration verified: Data, B, A, backup GPT, primary GPT order; GUID/EFI/Data preserved; all other root blocks identical')
    report['sourceAfterSha256'] = worker.file_hash(source)
    check(report['sourceAfterSha256'] == source_before, 'protected source changed')
    report.update(status='PASS_FILE_FIXTURE_PENDING_BOOT', targetLayout=next_layout,
                  actualGeometry=worker.actual_geometry(next_layout),
                  rootFilesystemGrowthImplemented=False, dataFilesystemGrown=False,
                  ramHandoffImplemented=False, productMigrationImplemented=False,
                  powerLossAtomic=False)
    worker.persist(case / 'fixture-result.json', report)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
