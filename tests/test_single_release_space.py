"""The previous OS carries installed application code into the signed root."""
from pathlib import Path
import runpy
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

TOOLS = Path(__file__).resolve().parents[1] / "platform/openwrt/tools"
sys.path.insert(0, str(TOOLS))
release = runpy.run_path(str(TOOLS / "Build-ElysiumSingleRelease.py"))
check_room = release["check_upgrade_room"]
MINIMUM = release["MIN_CARRY_BYTES"]


class SingleReleaseSpace(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.bin = self.root / "usr/bin"
        self.bin.mkdir(parents=True)
        self.benchmark = self.bin / "containerd-stress"
        self.benchmark.write_bytes(b"test")
        self.runtime = ["docker", "dockerd", "containerd", "ctr", "containerd-shim-runc-v2"]
        for name in self.runtime:
            (self.bin / name).write_text(name)

    def check(self, *available):
        with patch("shutil.disk_usage", side_effect=[SimpleNamespace(free=n) for n in available]):
            check_room(self.root)

    def test_preserve_everything_when_space_is_sufficient(self):
        self.assertGreaterEqual(MINIMUM, 49_096_404 + 727_040 + (4 << 20))
        self.check(MINIMUM)
        self.assertTrue(self.benchmark.exists())

    def test_reclaim_only_benchmark_and_recheck(self):
        self.check(35 << 20, MINIMUM)
        self.assertFalse(self.benchmark.exists())
        for name in self.runtime:
            self.assertEqual((self.bin / name).read_text(), name)

    def test_refuse_before_signing_even_after_reclaim(self):
        with self.assertRaisesRegex(ValueError, "insufficient space"):
            self.check(6 << 20, MINIMUM - 1)
        with self.assertRaisesRegex(ValueError, "insufficient space"):
            self.check(MINIMUM - 1)

    def test_refuse_linked_tool(self):
        self.benchmark.unlink()
        self.benchmark.symlink_to("ctr")
        with self.assertRaisesRegex(ValueError, "unexpected containerd-stress path"):
            self.check(1)
        self.assertEqual((self.bin / "ctr").read_text(), "ctr")


if __name__ == "__main__":
    unittest.main()
