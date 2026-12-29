"""Signed single-root sizing, app selection and offline browser seed regression."""
import hashlib
import io
import json
import lzma
from pathlib import Path
import runpy
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOOLS = Path(__file__).resolve().parents[1] / "platform/openwrt/tools"
sys.path.insert(0, str(TOOLS))
import elysium_single_capacity as capacity
from elysium_system_image import root_payload_range

MIB = capacity.MIB
release = runpy.run_path(str(TOOLS / 'Build-ElysiumSingleRelease.py'))
unpack = runpy.run_path(str(TOOLS.parent / "package/elysiumd/files/elysium-read-xz"))["unpack"]


class Sizing(unittest.TestCase):
    def test_legacy_bridge_or_growth_to_measured_demand(self):
        base = 512 * MIB
        self.assertEqual(capacity.next_capacity(base, 60 * MIB, 52 * MIB, base), base)
        with self.assertRaises(ValueError):
            capacity.next_capacity(base, 49 * MIB, 52 * MIB, base)
        self.assertEqual(capacity.next_capacity(base, 50 * MIB, 80 * MIB, 640 * MIB), 560 * MIB)
        self.assertEqual(capacity.next_capacity(base, 50 * MIB, 80 * MIB, 544 * MIB), 544 * MIB)
        self.assertEqual(capacity.factory_sizes(base, None), (640, 1760))
        self.assertEqual(capacity.factory_sizes(544 * MIB, None), (672, 1840))
        self.assertEqual(capacity.factory_sizes(768 * MIB, 1024), (1024, 2352))
        with self.assertRaises(ValueError):
            capacity.factory_sizes(768 * MIB, 640)
        with self.assertRaises(ValueError):
            capacity.factory_sizes(base + 1, None)

    def test_new_data_partition_has_room_for_a_dense_update_even_after_formatting(self):
        for payload in [512, 544, 1072, 1104, 2048, 16384]:
            slot, data = capacity.factory_sizes(payload * MIB, None)
            self.assertGreaterEqual(data * 7 // 8 - 256, slot * 2)
            self.assertEqual(data % 16, 0)
            self.assertLessEqual(66 + slot + data, 64 * 1024)
        # A large explicit system slot is not a request for two full-sized copies of empty padding.
        self.assertEqual(capacity.factory_sizes(512 * MIB, 32768), (32768, 1760))
        with self.assertRaisesRegex(ValueError, "update workspace"):
            capacity.factory_sizes(capacity.MAX_PAYLOAD, None)

    def test_reserve_uses_unpacked_code_and_a_floor(self):
        apps = {"world": {"legacy": 49_096_404}, "chat": {"legacy": 727_040}}
        self.assertEqual(capacity.migration_reserve(apps, 0), 52 * MIB)
        self.assertEqual(capacity.migration_reserve(apps, 80), 80 * MIB)
        apps["world"]["legacy"] = 64 * MIB
        self.assertEqual(capacity.migration_reserve(apps, 0), 69 * MIB)
        with self.assertRaises(ValueError):
            capacity.migration_reserve(apps, -1)

    def test_signed_capsule_uses_filesystem_length_but_not_slot_padding(self):
        system = {"startSector": 65 * 2048, "sectors": 640 * 2048}
        layout = {"layout": "elysium-single-v1-development", "partitions": {"system": system}}
        self.assertEqual(root_payload_range(layout, 2 << 30, 544 * MIB),
                         {"offset": 65 * MIB, "bytes": 544 * MIB})
        for size in (0, 512 * MIB - 1, 512 * MIB + 1, 641 * MIB):
            with self.assertRaises(ValueError):
                root_payload_range(layout, 2 << 30, size)
        with self.assertRaises(ValueError):
            root_payload_range({"partitions": {"A": system}}, 2 << 30, 544 * MIB)


class AppReleases(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name).resolve()
        self.args = SimpleNamespace(app_releases=self.directory, world=None, chat=None)
        self.key = Ed25519PrivateKey.generate()
        self.put("world", "1.1.9", 13)
        self.put("chat", "1.0.10", 11)

    def put(self, app, version, counter, advertised=None):
        folder = self.directory / ("Elysium-" + app.capitalize() + "-" + (advertised or version) + "-GitHub")
        folder.mkdir()
        path = folder / ("elysium-" + app + ".elyapp")
        payload = b"uipayload"
        meta = json.dumps(dict(id=app, name=app.title(), version=version, counter=counter, api=1, minOs=1295,
                               repository="echoe-starely/elysium-" + app,
                               sha256=hashlib.sha256(payload).hexdigest(), permissions=["native"],
                               ui=2, service=1, legacy=len(payload)-3)).encode()
        magic = b'ELYKIT1\n'
        path.write_bytes(magic + struct.pack("<I", len(meta)) + self.key.sign(magic + meta) + meta + payload)
        return path

    def select(self):
        return capacity.select_apps(self.args, lambda path, app: release["application_meta"](
            path, self.key.public_key(), app, 1300, False))

    def test_order_and_explicit_pair(self):
        world = self.put("world", "1.1.13", 16)
        self.put("world", "1.1.10", 14)
        self.assertEqual(self.select()["world"]["version"], "1.1.13")
        self.assertEqual(self.args.world, world)
        self.args.app_releases = None
        self.assertEqual(self.select()["chat"]["counter"], 11)
        self.args.chat = None
        with self.assertRaises(ValueError):
            self.select()

    def test_corrupt_newest_must_not_silently_fall_back(self):
        kit = self.put("world", "1.1.13", 16)
        kit.write_bytes(kit.read_bytes()[:-1] + b"!")
        with self.assertRaisesRegex(ValueError, "incompatible"):
            self.select()

    def test_counter_conflict_or_name_mismatch_is_not_an_update(self):
        self.put("world", "1.1.10", 13)
        with self.assertRaisesRegex(ValueError, "inconsistent"):
            self.select()

    def test_directory_cannot_promote_older_signed_package(self):
        self.put("world", "1.1.10", 14, "9.9.9")
        with self.assertRaisesRegex(ValueError, "directory"):
            self.select()


class OfflineSeed(unittest.TestCase):
    def test_reader_is_bounded_and_requires_one_complete_member(self):
        source = b"offline" * 200000
        data = lzma.compress(source)
        sink = io.BytesIO()
        unpack(io.BytesIO(data), sink, len(source))
        self.assertEqual(sink.getvalue(), source)
        for chunk, size in [(data[:-1], len(source)), (data + b"x", len(source)),
                            (data + data, len(source)), (data, len(source) - 1),
                            (data, len(source) + 1), (data, 0), (data, 481 * MIB)]:
            with self.assertRaises((ValueError, lzma.LZMAError)):
                unpack(io.BytesIO(chunk), io.BytesIO(), size)


if __name__ == "__main__":
    unittest.main()
