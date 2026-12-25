#!/usr/bin/env python3
"""Check A/B image capacity using small fixtures; never builds or writes a disk image."""
import importlib.util
import json
from pathlib import Path
import struct
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


PROJECT = Path(__file__).resolve().parents[2]
TOOLS = PROJECT / 'platform/openwrt/tools'
MIB = 1024**2
sys.path.insert(0, str(TOOLS))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, TOOLS / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = load('elysium_ab_builder', 'Build-ElysiumAbImage.py')
signer = load('elysium_image_signer', 'elysium_system_image.py')


def layout(root_mib=512, data_mib=128, single_root=False):
    total, definitions = builder.image_geometry(root_mib, data_mib, single_root)
    flavor = 'single' if single_root else 'ab'
    return total, {'layout': f'elysium-{flavor}-v1-development', 'partitions': {
        name: {'startSector': start, 'sectors': sectors}
        for name, start, sectors, _ in definitions
    }}


class FactoryCapacityTests(unittest.TestCase):
    def test_single_root_geometry_capsule_payload_and_boot(self):
        total, value = layout(31744, 128, single_root=True)
        self.assertEqual(list(value['partitions']), ['efi', 'system', 'data'])
        self.assertEqual(total // MIB, 66 + 31744 + 128)
        self.assertEqual(value['partitions']['data']['startSector'], (65 + 31744) * 2048)
        self.assertEqual(signer.root_payload_range(value, total), {'offset': 65 * MIB, 'bytes': 512 * MIB})
        self.assertRaises(ValueError, builder.image_geometry, 32769, 128, True)
        grub = builder.single_grub_config('system-uuid')
        self.assertEqual(grub.count('linux /boot/vmlinuz root=PARTUUID=system-uuid'), 2)
        self.assertIn('initrd /elysium-maint/recovery.gz', grub)
        self.assertIn('initrd /elysium-upgrade/recovery.gz', grub)
        self.assertNotIn('/boot/vmlinuz-B', grub)

    def test_default_layout_is_byte_for_byte_legacy_geometry(self):
        total, definitions = builder.image_geometry()
        self.assertEqual(total, 1218 * MIB)
        self.assertEqual(definitions, [
            ('efi', 2048, 131072, 'EF00'),
            ('A', 133120, 1048576, '8300'),
            ('B', 1181696, 1048576, '8300'),
            ('data', 2230272, 262144, '8300'),
        ])

    def test_thirty_gib_roots_leave_data_after_both_slots(self):
        total, value = layout(15360)
        parts = value['partitions']
        self.assertEqual(parts['A']['startSector'] * 512, 65 * MIB)
        self.assertEqual(parts['B']['startSector'] * 512, 15425 * MIB)
        self.assertEqual(parts['data']['startSector'] * 512, 30785 * MIB)
        self.assertEqual(sum(parts[name]['sectors'] * 512 for name in ('A', 'B')), 30 * 1024**3)
        self.assertEqual(total, 30914 * MIB)

    def test_all_supported_geometries_are_aligned_and_leave_backup_gpt_room(self):
        for root in (512, 513, 15360, 16384):
            for data in (128, 4096, 50110, 51200):
                with self.subTest(root=root, data=data):
                    if (66 + 2 * root + data) * MIB > signer.MAX_IMAGE_BYTES:
                        with self.assertRaises(ValueError):
                            builder.image_geometry(root, data)
                        continue
                    total, definitions = builder.image_geometry(root, data)
                    previous_end = 34
                    for _, start, sectors, _ in definitions:
                        self.assertEqual(start % 2048, 0)
                        self.assertEqual(sectors % 2048, 0)
                        self.assertGreaterEqual(start, previous_end)
                        previous_end = start + sectors
                    self.assertGreaterEqual(total // 512 - previous_end, 33)
                    self.assertLessEqual(total, signer.MAX_IMAGE_BYTES)

    def test_invalid_root_and_data_sizes_are_rejected(self):
        for root in (0, 511, 16385):
            with self.assertRaises(ValueError):
                builder.image_geometry(root)
        for data in (127, 51201):
            with self.assertRaises(ValueError):
                builder.image_geometry(512, data)

    def test_fifty_gib_data_and_exact_fifty_gib_disk_targets(self):
        data_total, _ = builder.image_geometry(512, 50 * 1024)
        self.assertEqual(data_total, (66 + 2 * 512 + 50 * 1024) * MIB)
        disk_total, _ = builder.image_geometry(512, 50110)
        self.assertEqual(disk_total, 50 * 1024 * MIB)

    def test_large_slots_still_authenticate_only_the_fixed_root_payload(self):
        for root in (512, 513, 15360, 16384):
            total, value = layout(root)
            self.assertEqual(signer.root_payload_range(value, total),
                             {'offset': 65 * MIB, 'bytes': 512 * MIB})

    def test_signer_rejects_small_oversize_unaligned_or_truncated_root_slots(self):
        total, value = layout(15360)
        root = value['partitions']['A']
        for sectors in (511 * 2048, 16385 * 2048, 512 * 2048 + 1):
            root['sectors'] = sectors
            with self.assertRaises(ValueError):
                signer.root_payload_range(value, total)
        root['sectors'] = 15360 * 2048
        with self.assertRaises(ValueError):
            signer.root_payload_range(value, root['startSector'] * 512 + 512 * MIB)

    def test_source_gpt_remains_read_only_and_requires_a_512_mib_filesystem(self):
        # GPT metadata is sufficient; no filesystem or large source file is allocated.
        with tempfile.TemporaryDirectory(prefix='elysium-ab-source-') as temporary:
            self.assertTrue(Path(temporary).resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()))
            source = Path(temporary) / 'source.img'
            raw = bytearray(2048)
            raw[512:520] = b'EFI PART'
            struct.pack_into('<QII', raw, 512 + 72, 2, 2, 128)
            struct.pack_into('<QQ', raw, 1024 + 32, 2048, 133119)
            struct.pack_into('<QQ', raw, 1024 + 128 + 32, 133120, 1181695)
            source.write_bytes(raw)
            before = builder.sha(source)
            self.assertEqual(builder.source_geometry(source), (MIB, 65 * MIB, 512 * MIB))
            self.assertEqual(builder.sha(source), before)
            struct.pack_into('<Q', raw, 1024 + 128 + 40, 1181695 + 2048)
            source.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, '512 MiB'):
                builder.source_geometry(source)
            raw[512:520] = b'NOT GPT!'
            source.write_bytes(raw)
            with self.assertRaisesRegex(ValueError, 'GPT'):
                builder.source_geometry(source)

    def test_large_image_capsule_records_fixed_payload_without_large_file_allocation(self):
        # Only capacity metadata and hashing/signing subprocesses are mocked here.
        # This checks capsule wiring, not cryptographic or whole-disk verification.
        total, value = layout(15360)
        public = bytes(range(32))
        der = bytes.fromhex('302a300506032b6570032100') + public
        with tempfile.TemporaryDirectory(prefix='elysium-image-capsule-') as temporary:
            self.assertTrue(Path(temporary).resolve().is_relative_to(Path(tempfile.gettempdir()).resolve()))
            disk = Path(temporary) / 'metadata.img'
            key = Path(temporary) / 'dummy-key'
            disk.write_bytes(bytes(signer.OFFSET + signer.CAPSULE_BYTES))
            key.write_bytes(b'dummy test key, not a credential')
            key.chmod(0o600)
            owner = key.lstat().st_uid
            original_stat = Path.stat
            original_lstat = Path.lstat

            def mock_stat(path, *args, **kwargs):
                if path == disk:
                    return SimpleNamespace(st_size=total)
                return original_stat(path, *args, **kwargs)

            def mock_lstat(path, *args, **kwargs):
                if path == key:
                    return SimpleNamespace(st_mode=stat.S_IFREG | 0o600, st_nlink=1,
                                           st_uid=owner, st_size=32)
                return original_lstat(path, *args, **kwargs)

            with patch.object(Path, 'stat', mock_stat), \
                    patch.object(Path, 'lstat', mock_lstat), \
                    patch.object(signer.os, 'geteuid', return_value=owner, create=True), \
                    patch.object(signer.subprocess, 'check_output', side_effect=[der, b's' * 64]), \
                    patch.object(signer, 'kernel_ranges', return_value=[{'offset': MIB, 'bytes': 3}]), \
                    patch.object(signer, 'image_digest', return_value='a' * 64), \
                    patch.object(signer, 'ranges_digest', return_value='b' * 64) as digest:
                signer.seal_image(disk, value, '0.1.0-r1', 1, key, public)
            encoded = disk.read_bytes()[signer.OFFSET:signer.OFFSET + signer.CAPSULE_BYTES]
            self.assertEqual(encoded[:8], signer.MAGIC)
            length = struct.unpack_from('<I', encoded, 8)[0]
            manifest = json.loads(encoded[76:76 + length])
            self.assertEqual(manifest['imageBytes'], total)
            self.assertEqual(manifest['rootfsOffset'], 65 * MIB)
            self.assertEqual(manifest['update']['rootfs']['bytes'], 512 * MIB)
            self.assertEqual(digest.call_args_list[-1].args[1],
                             [{'offset': 65 * MIB, 'bytes': 512 * MIB}])
            self.assertFalse(any(encoded[76 + length:]))


if __name__ == '__main__':
    unittest.main(verbosity=2)
