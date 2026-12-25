"""Exercise the login banner's output detection with real Linux descriptors."""

import os
from pathlib import Path
import subprocess
import sys
import unittest


TEXT_SH = (Path(__file__).resolve().parents[2] / "platform/openwrt/package"
           / "elysiumd/files/elysium-console-text.sh")
HEADING = '. "$1"; terminal_init_text && terminal_heading'
CHINESE = "悲剧并非终结，而是希望的起始".encode()
ENGLISH = b"Tragedy is not the end, but the beginning of hope."


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux procfs and PTYs")
class TerminalTextTest(unittest.TestCase):
    def render(self, term, *, stdin, stdout, fbterm=""):
        return subprocess.run(
            ["/bin/sh", "-ec", HEADING, "test-terminal", str(TEXT_SH)],
            env={**os.environ, "TERM": term, "ELYSIUM_FBTERM": fbterm}, stdin=stdin, stdout=stdout,
            stderr=subprocess.PIPE, check=True, timeout=5,
        )

    def test_pty_output(self):
        master, slave = os.openpty()
        try:
            for term, marker, expected in [("xterm-256color", "", CHINESE), ("dumb", "", ENGLISH),
                                           ("linux", "1", CHINESE), ("linux", "", ENGLISH)]:
                with self.subTest(term=term, marker=marker):
                    self.render(term, fbterm=marker, stdin=subprocess.DEVNULL, stdout=slave)
                    os.set_blocking(master, False)
                    self.assertIn(expected, os.read(master, 4096))
        finally:
            os.close(slave)
            os.close(master)

    def test_redirected_output_with_tty_input(self):
        master, slave = os.openpty()
        try:
            result = self.render("xterm", stdin=slave, stdout=subprocess.PIPE)
            self.assertIn(ENGLISH, result.stdout)
            self.assertNotIn(b"\x1b", result.stdout)
        finally:
            os.close(slave)
            os.close(master)


if __name__ == "__main__":
    unittest.main()
