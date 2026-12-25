"""Exercise the same Chat input gate that runs before a new image can be signed."""
import hashlib
import gzip
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

import build_upgrade as build
from publish_upgrade import check_acceptance


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ChatReleaseTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.web = self.root/"web"
        self.web.mkdir()
        self.host = self.root/"elysiumd"
        self.host.write_bytes(b"host with Chat and World")
        self.lock = self.root/"lock.json"
        actual = json.loads(Path(build.__file__).with_name("native-chat-r1235.json").read_bytes())
        self.components = {}
        self.assets = {}
        for name in actual["components"]:
            path = self.root/"chat"/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            self.components[name] = digest(path)
        for name in actual["console"]:
            path = self.web/name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(name.encode())
            self.assets[name] = digest(path)
        self.parent = {"manifest":{"releaseCounter":1234}, "bundle":{"sha256":"parent"},
                       "packagedDaemonSha256":"parent-host", "packagedConsoleAssets":self.assets}
        self.client = {"parent":"parent", "assets":self.assets}
        self.expected = {"parentBundleSha256":"parent", "parentDaemonSha256":"parent-host",
                         "parentComponents":self.components, "components":self.components,
                         "daemonSha256":digest(self.host), "console":self.assets,
                         "nativeLoginAdapterSha256":"ab"*32}
        self.lock.write_text(json.dumps(self.expected))

    def gate(self):
        return build.chat_release_inputs(SimpleNamespace(sha=digest), self.parent, self.root,
                                         self.client, self.web, self.lock)

    def test_complete(self):
        self.assertEqual(self.gate(), self.expected)

    def test_each_component_and_asset(self):
        paths = [self.root/"chat"/name for name in self.components] + [self.web/name for name in self.assets] + [self.host]
        for path in paths:
            with self.subTest(path=path):
                raw = path.read_bytes()
                path.unlink()
                with self.assertRaises((AssertionError, FileNotFoundError)):
                    self.gate()
                path.write_bytes(b"earlier release")
                with self.assertRaises(AssertionError):
                    self.gate()
                path.write_bytes(raw)
        self.assertEqual(self.gate(), self.expected)

    def test_missing_required_release_record(self):
        self.lock.unlink()
        with self.assertRaisesRegex(AssertionError, "requires a complete"):
            self.gate()

    def test_next_release_inherits_or_evolves_explicitly(self):
        self.parent["manifest"]["releaseCounter"] = 1235
        self.parent["packagedDaemonSha256"] = self.expected["daemonSha256"]
        self.lock.unlink()
        with self.assertRaisesRegex(AssertionError, "missing parent"):
            self.gate()
        self.parent["packagedChat"] = {"components":self.components}
        self.assertIsNone(self.gate())
        self.host.write_bytes(b"new host")
        with self.assertRaisesRegex(AssertionError, "requires a release lock"):
            self.gate()
        self.expected.update(parentDaemonSha256=self.parent["packagedDaemonSha256"], daemonSha256=digest(self.host))
        self.lock.write_text(json.dumps(self.expected))
        self.assertEqual(self.gate(), self.expected)

    def test_release_rejects_failed_boot_rollback_or_incomplete_readback(self):
        proof = dict(verified=True, manifestSha256="manifest",manifest={"releaseCounter":1235,"rootfs":{"sha256":"root"}},
                     bundle={"sha256":"candidate"},parentBundleSha256="parent",packagedChat={"components":self.components})
        vm = dict(status="PASS",usesPhysicalDevices=False,candidate="candidate",parent="parent",upgradedChat=200,
                  coldChat=200,oldChat=503,rollbackChat=503,installedComponentCount=1 + len(self.components),checkpointSha256="ab"*32)
        vm["r1235"] = dict(phase="confirmed",counter=1235,bundleSha256="candidate",manifestSha256="manifest",
                           guestImageAndKernelVerified=True)
        rows = {"/"+name:{"sha256":sha,"owner":"0:0","mode":"0644"} for name,sha in self.components.items()}
        readback = dict(release=1235,bundleSha256="candidate",rootfsSha256="root",files=rows)
        check_acceptance(proof,vm,readback)
        for fields in ({"candidate":"other"}, {"parent":"other"}, {"status":"RUNNING"}, {"upgradedChat":503},
                       {"coldChat":503}, {"rollbackChat":200}, {"checkpointSha256":""}, {"installedComponentCount":1}):
            with self.subTest(fields=fields), self.assertRaises(AssertionError):
                check_acceptance(proof,vm|fields,readback)
        for name in rows:
            with self.subTest(missing=name), self.assertRaises(AssertionError):
                check_acceptance(proof,vm,dict(readback,files={n:r for n,r in rows.items() if n!=name}))

    def test_active_validation_rejects_retired_social_components(self):
        current = build.CHAT_FILES | build.ACTIVE_CHAT_DEPENDENCIES
        self.assertTrue(build.valid_chat_paths(current))
        for retired in build.RETIRED_SOCIAL_COMPONENTS:
            with self.subTest(retired=retired):
                self.assertFalse(build.valid_chat_paths(current | {retired}))
        self.assertFalse(build.valid_chat_paths(current | {"usr/lib/elysium-chat/../../sbin/other"}))
        self.assertFalse(build.valid_chat_paths(current - {build.BROWSER_DIR + "chat_browser_network.py"}))
        jail = Path(build.__file__).parents[2] / "package/elysiumd/src/qq-native-jail.c"
        source = jail.read_text(encoding="utf-8")
        self.assertNotIn("bili-reader", source)
        self.assertNotIn("x-reader", source)

    def test_r1242_parent_tree_and_candidate_readback(self):
        self.parent["manifest"]["releaseCounter"] = 1242
        lock = json.loads(Path(build.__file__).with_name("native-chat-r1242.json").read_bytes())
        base = self.root/"parent"
        historical = {}
        for name in lock["components"]:
            path = base/name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(name.encode())
            historical[name] = digest(path)
        candidate = self.root/"candidate"
        shutil.copytree(base, candidate)
        components = {}
        sources = self.root/"chat"
        for name in (historical.keys() - build.RETIRED_SOCIAL_COMPONENTS) | build.NEW_SOCIAL_COMPONENTS:
            path = sources/name
            path.write_bytes(name.encode())
            components[name] = digest(path)
        for name in build.ACTIVE_CHAT_DEPENDENCIES - components.keys():
            (sources/name).write_bytes(name.encode())
            components[name] = digest(sources/name)
        manifest = {}
        for kind in ("engine", "worker"):
            name = build.BROWSER_DIR + "browser-" + kind + ".gz"
            raw = kind.encode()
            (sources/name).write_bytes(gzip.compress(raw))
            components[name] = digest(sources/name)
            manifest[kind+"Bytes"] = len(raw)
            manifest[kind+"Sha256"] = hashlib.sha256(raw).hexdigest()
        name = build.BROWSER_DIR + "browser-component.json"
        (sources/name).write_text(json.dumps(manifest))
        components[name] = digest(sources/name)
        public_client = build.BROWSER_DIR + "chat_browser.py"
        client_source = Path(build.__file__).parents[2] / "package/elysiumd/files/chat_browser.py"
        shutil.copyfile(client_source, sources/public_client)
        components[public_client] = digest(sources/public_client)
        self.parent["packagedChat"] = {"components": historical}
        self.expected.update(parentComponents=historical, components=components)
        self.lock.write_text(json.dumps(self.expected))
        self.assertEqual(self.gate(), self.expected)
        fs = SimpleNamespace(sha=digest)
        build.verify_chat(fs, base, historical, historical=True)
        shutil.copytree(sources, candidate, dirs_exist_ok=True)
        with self.assertRaisesRegex(AssertionError, "retired Chat file present"):
            build.verify_chat(fs, candidate, components)
        old = build.module(Path(build.__file__).with_name("legacy-image-helpers.py"), "frozen_fs")
        removed = build.remove_retired_chat(candidate, old.destination)
        self.assertEqual(removed, historical.keys() & build.RETIRED_SOCIAL_COMPONENTS)
        build.verify_chat(fs, candidate, components)
        self.assertEqual(digest(candidate/public_client), digest(client_source))
        with self.assertRaisesRegex(AssertionError, "retired X/B implementation"):
            build.verify_chat(fs, candidate, components | {public_client: lock["components"][public_client]})
        build.verify_chat(fs, base, historical, historical=True)
        # A replacement lock may retire only the X/B components.
        components.pop(build.BROWSER_DIR+"chat_browser.py")
        self.lock.write_text(json.dumps(self.expected))
        with self.assertRaises(AssertionError):
            self.gate()

    def test_common_browser_seeds_require_their_shared_runtime(self):
        self.parent["manifest"]["releaseCounter"] = 1242
        self.parent["packagedChat"] = {"components":dict(self.components)}
        components = dict(self.components)
        self.expected["components"] = components
        sources = self.root/"chat"
        def add(name,content):
            (sources/name).write_bytes(content)
            components[name] = digest(sources/name)
            self.lock.write_text(json.dumps(self.expected))
        for name in build.NEW_SOCIAL_COMPONENTS:
            add(name, name.encode())
        manifest = {}
        for kind in ("engine","worker"):
            data = kind.encode()*10
            manifest[kind+"Bytes"] = len(data)
            manifest[kind+"Sha256"] = hashlib.sha256(data).hexdigest()
            add(build.BROWSER_DIR+"browser-"+kind+".gz", gzip.compress(data,mtime=0))
        add(build.BROWSER_DIR+"browser-component.json", json.dumps(manifest).encode())
        for name in build.ACTIVE_CHAT_DEPENDENCIES-set(components):
            add(name, name.encode())
        self.assertEqual(self.gate(),self.expected)
        add(build.BROWSER_DIR+"browser-worker.gz",gzip.compress(b"mismatched",mtime=0))
        with self.assertRaises(AssertionError):
            self.gate()


if __name__ == "__main__":
    unittest.main()
