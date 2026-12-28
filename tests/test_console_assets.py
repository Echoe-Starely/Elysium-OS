"""Exercise both new image staging and an upgrade over an existing console."""
import gzip
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "platform/openwrt/tools"))
from elysium_console_assets import install_console, verify_image_console


MAIN = "assets/index-test_123.js"
PAGES = "assets/console-pages-abcEF_-X.js"
CSS = "assets/index-abcd1234.css"
LOGO = "assets/elysium-logo-translucent-a2345678.svg"
WALL = "assets/login-nebula---vEBuV7.jpg"


class ConsoleAssets(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.dist = Path(temp.name) / "dist"
        self.web = Path(temp.name) / "console"
        (self.dist / "assets").mkdir(parents=True)
        self.manifest = {
            "index.html": {"file": MAIN, "dynamicImports": ["src/deferred.ts"]},
            "src/deferred.ts": {"file": PAGES},
            "src/assets/elysium-logo-translucent.svg": {"file": LOGO},
            "src/assets/login-nebula.jpg": {"file": WALL},
            "style.css": {"file": CSS},
        }
        for name, body in {
            "index.html": f'<script src="./{MAIN}"></script><link href="./{CSS}"><link href="./{LOGO}">',
            MAIN: f'import("./{Path(PAGES).name}"); "{Path(LOGO).name}"; "{Path(WALL).name}"',
            PAGES: f'import "./{Path(MAIN).name}"',
            CSS: "body {}", LOGO: "<svg/>", WALL: "jpg", "yaml-LICENSE.txt": "notice",
            "console-manifest.json": json.dumps(self.manifest),
        }.items():
            (self.dist / name).write_text(body)

    def test_new_image_and_second_install(self):
        install_console(self.dist, self.web)
        self.assertFalse((self.web / "console-manifest.json").exists())
        self.assertFalse((self.web / (WALL + ".gz")).exists())
        for name in (MAIN, CSS, LOGO, PAGES):
            original = (self.dist / name).read_bytes()
            self.assertEqual((self.web / name).read_bytes(), original)
            self.assertEqual(gzip.decompress((self.web / (name + ".gz")).read_bytes()), original)
        receipt = self.receipt()
        install_console(self.dist, self.web)
        self.assertEqual(self.receipt(), receipt)
        verify_image_console(receipt, lambda name: (self.web / name).read_bytes())
        (self.web / (PAGES + ".gz")).write_bytes(b"stale")
        with self.assertRaisesRegex(ValueError, "differs"):
            verify_image_console(receipt, lambda name: (self.web / name).read_bytes())
        del receipt[PAGES]
        with self.assertRaisesRegex(ValueError, "missing"):
            verify_image_console(receipt, lambda name: (self.web / name).read_bytes())

    def receipt(self):
        return {p.relative_to(self.web).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
                for p in self.web.rglob("*") if p.is_file()}

    def test_upgrade_preserves_independent_apps(self):
        assets = self.web / "assets"
        assets.mkdir(parents=True)
        stale = ["index-abc12345.js", "index-abc12345.css.gz", "console-pages-abc12345.js.gz",
                 "elysium-logo-translucent-1234aBCd.svg", "login-nebula-X2345678.jpg"]
        keep = ["seed-chat.elypkg.gz", "bundle-world.elypkg.gz", "elysium-chat.js",
                "elysium-world.js", "other-module.js"]
        for name in stale + keep:
            (assets / name).write_bytes(b"old")
        install_console(self.dist, self.web)
        for name in stale:
            self.assertFalse((assets / name).exists())
        for name in keep:
            self.assertEqual((assets / name).read_bytes(), b"old")

    def test_incomplete_build_cannot_replace_old_entry(self):
        install_console(self.dist, self.web)
        before = self.receipt()
        for name in (PAGES, CSS, LOGO, WALL, "console-manifest.json"):
            with self.subTest(name=name):
                path = self.dist / name
                data = path.read_bytes()
                path.unlink()
                with self.assertRaises(FileNotFoundError):
                    install_console(self.dist, self.web)
                self.assertEqual(self.receipt(), before)
                path.write_bytes(data)

    def test_rejects_extra_or_mixed_outputs(self):
        extra = self.dist / (PAGES + ".gz")
        extra.write_bytes(b"untrusted")
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            install_console(self.dist, self.web)
        extra.unlink()
        (self.dist / MAIN).write_text('import("./console-pages-obsolete.js")')
        with self.assertRaisesRegex(ValueError, "does not reference"):
            install_console(self.dist, self.web)
        self.assertFalse(self.web.exists())

    def test_only_reserved_paths_allowed(self):
        for name in ("../index.html", "assets/elysium-chat.js", "assets/console-pages-short.js"):
            self.manifest["src/deferred.ts"]["file"] = name
            (self.dist / "console-manifest.json").write_text(json.dumps(self.manifest))
            with self.assertRaisesRegex(ValueError, "unexpected console path"):
                install_console(self.dist, self.web)

    def test_rejects_symlinks(self):
        (self.dist / WALL).unlink()
        (self.dist / WALL).symlink_to(self.dist / MAIN)
        with self.assertRaisesRegex(ValueError, "unsupported console file"):
            install_console(self.dist, self.web)


if __name__ == "__main__":
    unittest.main()
