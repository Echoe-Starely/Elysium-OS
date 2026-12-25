"""Exercise the init and runner staged by the signed-upgrade builder."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import build_upgrade as build


FILES = Path(__file__).resolve().parents[2] / "package/elysiumd/files"
LIMITS = b'procd_set_param limits core="0"'
NOFILE = b' nofile="16384 16384"'
RUN_COMMAND = b'procd_set_param command /usr/sbin/elysium-world-runner'
LEGACY_INIT = b'#!/bin/sh\nstart_service() {\n    release_specific_fix\n    ' + RUN_COMMAND + b'\n    ' + LIMITS + b'\n}\n'


class WorldServiceLimitsTest(unittest.TestCase):
    def stage(self, version, script):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "elysium-world.init"
            source.write_bytes(script)
            init = root / build.WORLD_INIT
            runner = root / build.WORLD_RUNNER
            init.parent.mkdir(parents=True)
            runner.parent.mkdir(parents=True)
            runner.write_bytes((FILES / "elysium-world-runner").read_bytes())
            build.stage_world_service(source, root, version)
            self.assertEqual(source.read_bytes(), script)
            return init.read_bytes(), runner.read_bytes()

    def test_current_release_upgrades_inherited_script_idempotently(self):
        first, runner = self.stage(1250, LEGACY_INIT)
        self.assertIn(b"release_specific_fix", first)
        self.assertIn(RUN_COMMAND + b" --service", first)
        self.assertIn(b'procd_append_param limits nofile="$nofile $nofile"', first)
        self.assertEqual(self.stage(1250, LEGACY_INIT.replace(LIMITS, LIMITS + NOFILE)), (first, runner))
        self.assertEqual(self.stage(1251, first), (first, runner))
        self.assertEqual(runner, (FILES / "elysium-world-runner").read_bytes())

    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_fresh_image_uses_the_same_procd_arguments(self):
        script = (FILES / "elysium-world.init").read_bytes()
        self.assertEqual(self.stage(1250, script)[0], script)
        built = self.stage(1250, LEGACY_INIT)[0]
        stub = """
release_specific_fix() { :; }
world_network() { :; }
read_state() { echo READY; }
jsonfilter() { cat; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { for arg in "$@"; do printf '<%s>' "$arg"; done; echo; }
procd_append_param() { procd_set_param "$@"; }
probe() { if [ "$1" = ok ]; then echo 70000; else return 1; fi; }
"""
        for source in (script, built):
            data = source.decode().replace(". /usr/share/elysium/world/network.sh", ":")
            data = data.replace("/usr/sbin/elysiumd --world-runtime-configuration", "read_state")
            for outcome in ("ok", "failure"):
                body = data.replace("/usr/sbin/elysium-world-runner --nofile-limit", "probe " + outcome)
                result = subprocess.run(["sh", "-c", stub + body + "\nstart_service"], capture_output=True, text=True, check=True)
                self.assertIn("<command></usr/sbin/elysium-world-runner><--service>", result.stdout)
                self.assertIn("<limits><core=0>", result.stdout)
                self.assertEqual("<limits><nofile=70000 70000>" in result.stdout, outcome == "ok")

    def test_explicit_service_limits_survive_upgrade(self):
        custom = LEGACY_INIT.replace(LIMITS, LIMITS + b' nofile="1500 3000"')
        first, _ = self.stage(1250, custom)
        self.assertEqual(first, custom.replace(RUN_COMMAND, RUN_COMMAND + b" --service"))
        self.assertEqual(self.stage(1251, first)[0], first)
        # A new-style explicitly fixed limit may equal the old shipped value.
        chosen = first.replace(b"1500 3000", b"16384 16384")
        self.assertEqual(self.stage(1251, chosen)[0], chosen)

    def test_historical_release_keeps_original_init_and_runner(self):
        for version in (1225, 1249):
            with self.subTest(version=version):
                init, runner = self.stage(version, LEGACY_INIT)
                self.assertEqual(init, LEGACY_INIT)
                self.assertEqual(hashlib.sha256(runner).hexdigest(), "9e2fe2cb673add35a75eca26f4d753427245fef469ba4534782456501c650cc3")

    @unittest.skipUnless(shutil.which("sh"), "requires a POSIX shell")
    def test_respawn_guard_handles_old_limits_and_preserves_other_limits(self):
        runner = (FILES / "elysium-world-runner").read_text()
        # Run both the entry dispatch and the real exec tail. No router services are started.
        dispatch = runner.split(". /usr/share/elysium/world/network.sh\n")[0]
        _, tail = runner.split("export ELYSIUM_WORLD_LOCAL_DNS_ZONES ELYSIUM_WORLD_LOCAL_DNS_PORT\n")
        tail = tail.replace('exec "$core" "$run/active.json"', 'printf "%s %s\\n" "$soft" "$hard"')
        fixture = """
soft=$1 hard=$2 allowed=$3 mode=$4
shift 4
[ "$mode" != current ] || set -- --service
ulimit() {
    case "$1" in
        -Sn) echo "$soft";;
        -Hn) echo "$hard";;
        -n) [ "$2" -le "$hard" ] || [ "$allowed" = yes ] || return 1
            soft=$2 hard=$2;;
        *) exit 2;;
    esac
}
"""
        cases = [
            (1024, 4096, "yes", "legacy", 1048576, "1000000 1000000"),
            (16384, 16384, "yes", "legacy", 65536, "65536 65536"),
            (1024, 4096, "no", "legacy", 1048576, "4096 4096"),
            (16384, 16384, "yes", "current", 1048576, "16384 16384"),
            (1024, 4096, "yes", "current", 1048576, "1024 4096"),
            (2048, 4096, "yes", "legacy", 1048576, "2048 4096"),
            (1024, 8192, "yes", "legacy", 1048576, "1024 8192"),
            (2000000, 2000000, "yes", "legacy", 1048576, "2000000 2000000"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            ceiling_file = Path(directory) / "nr_open"
            for soft, hard, raiseable, mode, ceiling, expected in cases:
                with self.subTest(soft=soft, hard=hard, mode=mode, ceiling=ceiling, raiseable=raiseable):
                    ceiling_file.write_text(str(ceiling) + "\n")
                    body = dispatch.replace("/proc/sys/fs/nr_open", '"$NR_OPEN_FIXTURE"') + tail
                    run = subprocess.run(["sh", "-eu", "-c", fixture + body, "test", str(soft), str(hard), raiseable, mode],
                                         env={**os.environ, "NR_OPEN_FIXTURE": str(ceiling_file)},
                                         text=True, capture_output=True, check=True)
                    self.assertEqual(run.stdout.strip(), expected)

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("sh"), "requires Linux shell rlimits")
    def test_real_probe_honours_kernel_ceiling_and_unprivileged_inherited_hard(self):
        import resource
        script = (FILES / "elysium-world-runner").read_text()
        maximum = min(1000000, int(Path("/proc/sys/fs/nr_open").read_text()))
        probe = ["sh", "-c", script, "world-runner", "--nofile-limit"]
        result = subprocess.run(probe, check=True, capture_output=True, text=True)
        candidate = int(result.stdout)
        self.assertTrue(0 < candidate <= maximum)
        def restrict_child():
            if os.geteuid() == 0:
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)
            resource.setrlimit(resource.RLIMIT_NOFILE, (256, 512))
        bounded = subprocess.run(probe, preexec_fn=restrict_child, capture_output=True, text=True, check=True)
        self.assertEqual(int(bounded.stdout), min(512, maximum))

    @unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("sh"), "requires Linux procfs")
    def test_low_ceiling_read_from_real_procfs_with_partial_read_semantics(self):
        import resource
        hard = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
        real_max = int(Path("/proc/sys/fs/nr_open").read_text())
        script = (FILES / "elysium-world-runner").read_text()
        # Regular temporary files do not emulate the short-read behaviour of a
        # numeric sysctl. Borrow a smaller read-only value on the same procfs.
        for candidate in (Path("/proc/sys/fs/overflowuid"), Path("/proc/sys/net/core/somaxconn")):
            if not candidate.is_file():
                continue
            ceiling = int(candidate.read_text())
            if ceiling <= 1 or ceiling >= min(real_max, 1000000) or (hard >= 0 and ceiling > hard):
                continue
            program = script.replace("/proc/sys/fs/nr_open", str(candidate))
            result = subprocess.run(["sh", "-c", program, "world-runner", "--nofile-limit"],
                                    capture_output=True, text=True, check=True)
            self.assertEqual(int(result.stdout), ceiling)
            return
        self.skipTest("no smaller readable numeric sysctl within this host's inherited limit")

    def test_ambiguous_or_unknown_input_does_not_publish(self):
        for script in (b"", LEGACY_INIT.replace(RUN_COMMAND, b"another_program"), LEGACY_INIT + b"\n" + LIMITS,
                       LEGACY_INIT.replace(LIMITS, LIMITS + b' nofile="8000 2000"'),
                       LEGACY_INIT + b'\nprocd_append_param limits nofile="888 888"'):
            with self.subTest(script=script), self.assertRaises(ValueError):
                self.stage(1250, script)


if __name__ == "__main__":
    unittest.main()
