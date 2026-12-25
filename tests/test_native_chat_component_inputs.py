"""Verify Factory/online component routing using tiny synthetic inputs, without building an image."""
import hashlib
import io
import json
import os
import runpy
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "platform/openwrt/tools"))
import elysium_browser_component as browser
import elysium_chat_component as chat


class QQProcessLaunch(unittest.TestCase):
    def run_launcher(self, mode="resume", bound="", saved="", saved_status=0, profile=None, fallback="none"):
        launcher = ROOT / browser.FILES / "qq-native.py"
        # The deployed launcher runs on Linux. Stub its POSIX dependencies and
        # all process/file effects so this process contract is testable elsewhere.
        with patch.dict(sys.modules, resource=Mock(), fcntl=Mock(LOCK_EX=2, LOCK_NB=4)):
            main = runpy.run_path(str(launcher))["main"]
        events = []
        process_api = Mock()
        children = [Mock(pid=pid) for pid in (101, 102, 103)]
        for child in children:
            def finished(pid=child.pid):
                events.append(("poll", pid))
                return 0
            child.poll.side_effect = finished
        process_api.Popen.side_effect = children
        process_api.run.return_value = Mock(returncode=saved_status, stdout=saved)
        os_api = Mock(O_RDONLY=0, O_DIRECTORY=2, O_NOFOLLOW=4,
                      environ={"NAPCAT_QUICK_ACCOUNT": "unmanaged", "NAPCAT_QUICK_PASSWORD": "unmanaged"})
        os_api.fork.return_value = 110
        os_api.waitpid.side_effect = lambda pid, flags: (110, 0) if pid == 110 else (0, 0)
        selector_api = Mock()
        elapsed = 0
        def select(timeout):
            nonlocal elapsed
            elapsed += timeout
            return []
        selector_api.DefaultSelector.return_value.select.side_effect = select
        running = {child.pid for child in children}
        def close_qq():
            events.append(("leader-term", 102))
            if fallback == "none":
                running.remove(102)
        children[1].terminate.side_effect = close_qq
        def signal_group(pid, sig):
            if pid not in running:
                raise ProcessLookupError
            events.append((sig, pid))
            if sig and not (pid == 102 and sig == 15 and fallback == "group-kill"):
                running.remove(pid)
        os_api.killpg.side_effect = signal_group
        with patch.dict(main.__globals__, read_secret=Mock(return_value="ab" * 32), Path=Mock(), resource=Mock(),
                        selectors=selector_api, time=Mock(monotonic=lambda: elapsed),
                        signal=Mock(SIGTERM=15, SIGKILL=9), os=os_api,
                        subprocess=process_api, as_user=lambda uid: uid, PROFILE=profile or Path("unused-profile"),
                        startup_options=lambda: (mode, bound)):
            main()
        return process_api, events

    def test_qq_and_worker_can_finish_before_display_shuts_down(self):
        process_api, events = self.run_launcher()
        _, qq, worker = process_api.Popen.call_args_list
        self.assertEqual(qq.args[0], ["/opt/QQ/qq"])
        for process, uid in ((qq, 1000), (worker, 10001)):
            self.assertEqual((process.kwargs["user"], process.kwargs["group"]), (uid, uid))
            self.assertEqual(process.kwargs["extra_groups"], [])
        display_stop = events.index((15, 101))
        for action, pid in (("leader-term", 102), (15, 103)):
            self.assertIn(("poll", pid), events[events.index((action, pid)):display_stop])
        self.assertNotIn((15, 102), events)

    def test_qq_shutdown_escalates_only_when_its_group_survives_the_grace_period(self):
        for fallback in ("group-term", "group-kill"):
            with self.subTest(fallback=fallback):
                _, events = self.run_launcher(fallback=fallback)
                self.assertLess(events.index(("leader-term", 102)), events.index((15, 102)))
                if fallback == "group-kill":
                    self.assertLess(events.index((15, 102)), events.index((9, 102)))
                else:
                    self.assertNotIn((9, 102), events)

    def test_quick_login_prefers_latest_confirmed_account_then_legacy_binding(self):
        for bound, saved, expected in [
            ("789123", "790000", "790000"), ("789123", "", "789123"),
            ("", "790000", "790000"), ("", "01", ""), ("", "12\n34", ""),
            ("", "７８９", ""), ("", "9" * 20, "9" * 20), ("", "9" * 21, ""),
        ]:
            with self.subTest(bound=bound, saved=saved):
                process_api, _ = self.run_launcher(bound=bound, saved=saved)
                display, qq, worker = process_api.Popen.call_args_list
                self.assertEqual(process_api.run.call_args.kwargs["preexec_fn"], 10001)
                for child in (worker, display):
                    self.assertNotIn("NAPCAT_QUICK_ACCOUNT", child.kwargs["env"])
                self.assertNotIn("NAPCAT_QUICK_PASSWORD", qq.kwargs["env"])
                self.assertEqual(qq.args[0][1:], ["-q", expected] if expected else [])
                self.assertEqual(qq.kwargs["env"].get("NAPCAT_QUICK_ACCOUNT", ""), expected)
                self.assertEqual(worker.kwargs["env"]["ELYSIUM_CHAT_LOGIN_MODE"], "resume")

    def test_first_login_skips_restore_only_for_an_empty_profile_and_verified_absent_hint(self):
        with tempfile.TemporaryDirectory() as temporary:
            profile = Path(temporary)
            cases = [("", 0, "", "qr"), ("", 1, "", "resume"), ("", 0, "456", "resume"),
                     ("123", 0, "", "resume"), ("invalid", 0, "", "resume")]
            for saved, status, bound, expected in cases:
                with self.subTest(expected=expected, status=status, saved=saved, bound=bound):
                    process, _ = self.run_launcher(saved=saved, saved_status=status, bound=bound, profile=profile)
                    for child in process.Popen.call_args_list[1:]:
                        self.assertEqual(child.kwargs["env"]["ELYSIUM_CHAT_LOGIN_MODE"], expected)
            (profile / "global").mkdir()
            process, _ = self.run_launcher(profile=profile)
            for child in process.Popen.call_args_list[1:]:
                self.assertEqual(child.kwargs["env"]["ELYSIUM_CHAT_LOGIN_MODE"], "resume")

    def test_saved_account_distinguishes_unreadable_history_from_no_confirmed_account(self):
        with patch.dict(sys.modules, resource=Mock(), fcntl=Mock()):
            read = runpy.run_path(str(ROOT / browser.FILES / "qq-native.py"))["saved_account"]
        with tempfile.TemporaryDirectory() as temporary:
            history = Path(temporary) / "chat.sqlite"
            with patch.dict(read.__globals__, HISTORY=history):
                self.assertEqual(read(), "")
                db = sqlite3.connect(history)
                try:
                    self.assertIsNone(read())
                    db.execute("CREATE TABLE qq_session (id INTEGER PRIMARY KEY, last_account TEXT NOT NULL)")
                    self.assertEqual(read(), "")
                    db.execute("BEGIN EXCLUSIVE")
                    self.assertIsNone(read())
                    db.execute("INSERT INTO qq_session VALUES (1, '456')")
                    db.commit()
                    self.assertEqual(read(), "456")
                finally:
                    db.close()

    def test_explicit_scan_preserves_profile_without_requesting_quick_login(self):
        process_api, _ = self.run_launcher(mode="qr", bound="789123", saved="790000")
        process_api.run.assert_not_called()
        _, qq, worker = process_api.Popen.call_args_list
        self.assertEqual(qq.args[0], ["/opt/QQ/qq"])
        self.assertNotIn("NAPCAT_QUICK_ACCOUNT", qq.kwargs["env"])
        self.assertEqual(worker.kwargs["env"]["ELYSIUM_CHAT_LOGIN_MODE"], "qr")


class BrowserReleaseInputs(unittest.TestCase):
    def test_engine_zip_timestamps_restore_exact_pinned_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            archive = Path(temporary) / "omni.ja"
            groups = [[1, "2026-11-07T02:54:28"], [1, "2026-11-07T02:54:30"]]
            with zipfile.ZipFile(archive, "w") as stream:
                for second in (28, 30):
                    info = zipfile.ZipInfo(f"modules/{second}.js", (2026, 11, 7, 2, 54, second))
                    stream.writestr(info, b"module content", compress_type=zipfile.ZIP_DEFLATED)
            pinned = archive.read_bytes()
            with self.assertRaisesRegex(ValueError, "resource count"):
                browser.restore_engine_times(archive, groups[:1])
            browser.restore_engine_times(archive, [[2, "2025-01-02T01:02:04"]])
            self.assertNotEqual(archive.read_bytes(), pinned)
            browser.restore_engine_times(archive, groups)
            self.assertEqual(archive.read_bytes(), pinned)

    def test_provision_sources_factory_update_and_prior_receipts(self):
        with tempfile.TemporaryDirectory() as temporary:
            project = Path(temporary)
            files = project / browser.FILES
            files.mkdir(parents=True)
            shutil.copyfile(ROOT / browser.FILES / "chat_browser_payload.py", files / "chat_browser_payload.py")
            supplied = project / "supplied"
            supplied.mkdir()
            worker = supplied / "worker"
            worker.write_bytes(b"fixture executable")
            engine = supplied / "engine.tar"
            item = tarfile.TarInfo("firefox/firefox")
            item.mode = 0o755
            item.size = 3
            with tarfile.open(engine, "w") as data:
                data.addfile(item, io.BytesIO(b"abc"))
            row = ["firefox", True, 3, hashlib.sha256(b"abc").hexdigest()]
            tree = hashlib.sha256((json.dumps(row, separators=(",",":"))+"\n").encode()).hexdigest()
            manifest = dict(engineFile=engine.name, engineBytes=engine.stat().st_size, engineTree=tree,
                            engineSha256=browser.file_digest(engine), workerFile=worker.name,
                            workerBytes=worker.stat().st_size, workerSha256=browser.file_digest(worker))
            (files/"chat-browser-component.json").write_text(json.dumps(manifest))
            with patch.dict(os.environ, ELYSIUM_CHAT_BROWSER_COMPONENTS=str(supplied)):
                installed, records = browser.browser_components(project, prepare=True)
            self.assertEqual([p.read_bytes() for p in installed], [engine.read_bytes(),worker.read_bytes()])
            qq = project/browser.ARTIFACTS/"qq.tar"
            qq.write_bytes(b"qq fixture")
            qq_record = dict(filename=qq.name, bytes=qq.stat().st_size, sha256=browser.file_digest(qq))
            (files/"chat-component.json").write_text(json.dumps(qq_record))
            receipt = dict(managedChatComponent=qq_record, managedChatBrowserComponents=records)
            out, seed = project/"update", project/"data"
            import gzip
            offline = project/"offline"
            browser.stage_browser_seeds(project,offline)
            for kind, source in (("engine",engine), ("worker",worker)):
                packed = offline/("browser-"+kind+".gz")
                first = packed.read_bytes()
                self.assertEqual(gzip.decompress(first), source.read_bytes())
                browser.stage_browser_seeds(project,offline)
                self.assertEqual(packed.read_bytes(),first)
            out.mkdir()
            sources, _ = chat.release_component(project, receipt, out)
            seed.mkdir()
            chat.stage_factory_seed(seed, sources)
            for p in (out/"components", seed/"applications/elysium.chat/components"):
                self.assertEqual({x.name:x.read_bytes() for x in p.iterdir()},
                                 {x.name:x.read_bytes() for x in [qq,worker,engine]})
            old = project/"old"
            old.mkdir()
            chat.release_component(project, dict(managedChatComponent=qq_record), old)
            self.assertEqual([x.name for x in (old/"components").iterdir()], [qq.name])
            installed[1].write_bytes(b"incorrect")
            with self.assertRaisesRegex(ValueError,"Incorrect bytes"):
                browser.browser_components(project)

    def test_root_files_match_package_recipe_and_component_inspection(self):
        files = ROOT/browser.FILES
        makefile = (files.parent/"Makefile").read_text(encoding="utf8")
        controls = (ROOT/"platform/openwrt/tools/Test-ElysiumdPackage.ps1").read_text(encoding="utf8")
        readback = (ROOT/"platform/openwrt/tools/elysium_chat_component.py").read_text(encoding="utf8")
        for source in [*files.glob("chat_*.py"), *files.glob("chat_social_*.js"), files/"worker.py"]:
            with self.subTest(source=source.name):
                self.assertIn("./files/"+source.name, makefile)
                self.assertIn("input = '"+source.name+"'",controls)
                self.assertIn('": "'+source.name+'"',readback)

    def test_generated_inputs_require_an_x86_64_jail_and_exact_uncompressed_seeds(self):
        import gzip
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            jail = root / "native-jail"
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            header[18:20] = b"\x3e\x00"
            jail.write_bytes(header)
            manifest = {}
            for kind in ("engine", "worker"):
                data = f"fixture {kind}".encode()
                (root / f"browser-{kind}.gz").write_bytes(gzip.compress(data))
                manifest[kind+"Bytes"] = len(data)
                manifest[kind+"Sha256"] = hashlib.sha256(data).hexdigest()
            chat.verify_build(jail, root, manifest)
            jail.write_bytes(b"not an ELF")
            with self.assertRaisesRegex(ValueError, "x86-64"):
                chat.verify_build(jail, root, manifest)
            jail.write_bytes(header)
            for data, error in [(b"changed", "Incorrect"), (b"x"*(manifest["workerBytes"]+1), "Oversized")]:
                (root/"browser-worker.gz").write_bytes(gzip.compress(data))
                with self.assertRaisesRegex(ValueError, error):
                    chat.verify_build(jail, root, manifest)

    @unittest.skipUnless(shutil.which("make"), "requires GNU make for OpenWrt recipe expansion")
    def test_chat_recipe_expands_only_when_selected_and_contains_all_source_inputs(self):
        files = ROOT/browser.FILES
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            for filename in ("rules.mk", "package.mk"):
                (fixture/filename).touch()
            # Expand the actual OpenWrt package entry points without executing a build or install.
            probe = fixture/"probe.mk"
            probe.write_text("include Makefile\n$(info $(Build/Prepare))\n$(info $(Build/Compile))\n"
                             "$(info $(call Package/elysiumd/install,/image))\n.PHONY: probe\nprobe:\n")
            def recipe(selected):
                return subprocess.check_output(["make","-rRns","-f",str(probe),"probe",f"TOPDIR={fixture}",
                    f"INCLUDE_DIR={fixture}","STAMP_PREPARED=prepared",f"ELYSIUM_CHAT_INCLUDED={selected}"],
                    cwd=files.parent, text=True, encoding="utf8")
            self.assertNotIn("/image/usr/lib/elysium-chat", recipe(0))
            enabled = recipe(1)
            self.assertIn("--stage-seeds", enabled)
            self.assertIn("/src/qq-native-jail.c", enabled)
            for source in [*files.glob("chat_*.py"), *files.glob("chat_social_*.js"), files/"worker.py"]:
                self.assertIn(f"./files/{source.name} /image/usr/lib/elysium-chat/{source.name}", enabled)
            self.assertNotIn("bili-reader", enabled)
            self.assertNotIn("x-reader", enabled)
