"""Measure terminal cells on Linux. Set TARGET_BUSYBOX to the firmware binary to test its ash and awk."""

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unicodedata
import unittest


PACKAGE = Path(__file__).resolve().parents[2] / "platform/openwrt/package/elysiumd"
FILES = PACKAGE / "files"
ROWS = [
    ("系统负载：", "Load:", "2.10 12.04 101.50", "运行时间：", "Uptime:", "13 min"),
    ("内存已用：", "Memory:", "50% of 2048MB", "IP 地址：", "IP address:", "10.0.2.15"),
    ("系统存储：", "System disk:", "9% of 8.0G", "CPU 信息：", "CPU:", "Test CPU"),
]
SGR = re.compile(r"\x1b\[[0-9;]*m")
RULE = re.compile(r" *-(?: -)+ *")
ZH_TITLE = "Elysium OS · 悲剧并非终结，而是希望的起始"
EN_TITLE = "Elysium OS - Tragedy is not the end, but the beginning of hope."


def cell_offset(line, index):
    # Native CJK occupies two cells. Each direct-font half in U+F100..F1FF occupies one.
    return sum(2 if unicodedata.east_asian_width(ch) in {"W", "F"} else 1
               for ch in line[:index])


@unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux PTYs and a C compiler")
class TerminalLayoutTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix="elysium-layout-")
        cls.addClassCleanup(temporary.cleanup)
        root = Path(temporary.name)
        helper = root / "font"
        glyphs = FILES / "elysium-console-glyphs.hex"
        subprocess.run(["cc", f'-DGLYPH_FILE="{glyphs}"', str(PACKAGE / "src/elysium-console-font.c"),
                        "-o", str(helper)], check=True)
        codes = [int(line.split(":")[0], 16) for line in glyphs.read_text().splitlines()]
        cls.vt_labels = {code: chr(0xf100 + 2 * i) + chr(0xf101 + 2 * i) for i, code in enumerate(codes)}

        # Select the rendering mode explicitly: loading a kernel font needs a real VT.
        # All labels pass through the production terminal_text, including its C encoder.
        text = (FILES / "elysium-console-text.sh").read_text().replace("/usr/sbin/elysium-console-font", str(helper))
        cls.shell = ["/bin/sh"]
        if os.environ.get("TARGET_BUSYBOX"):
            binary = shutil.which(os.environ["TARGET_BUSYBOX"])
            if not binary:
                raise FileNotFoundError(f"BusyBox executable not found: {os.environ['TARGET_BUSYBOX']}")
            command = [binary]
            try:
                subprocess.run([*command, "true"], check=True)
            except FileNotFoundError:
                # A glibc host may lack the interpreter embedded in the OpenWrt ELF.
                lib = Path(binary).resolve().parents[1] / "lib"
                command = [str(lib / "ld-musl-x86_64.so.1"), "--library-path", str(lib), binary]
            cls.shell = [*command, "ash"]
            text += '\nawk() { ' + shlex.join([*command, "awk"]) + ' "$@"; }\n'
        (root / "text.sh").write_text(text + """
terminal_init_text() { terminal_language=$TEST_TERMINAL_LANGUAGE; }
df() { printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\nroot 8388608 754975 7633633 9%% /\\n'; }
ip() { printf '2: eth0 inet 10.0.2.15/24 scope global\\n'; }
""")
        fixtures = {
            "loadavg": "2.10 12.04 101.50 1/10 42\n",
            "uptime": "780.00 200.00\n",
            "meminfo": "MemTotal: 2097152 kB\nMemAvailable: 1048576 kB\n",
            "cpuinfo": "model name : Test CPU\n",
        }
        cls.screen = root / "screen"
        source = (FILES / "elysium-console-screen").read_text()
        source = source.replace("/usr/share/elysium/terminal/text.sh", str(root / "text.sh"))
        source = source.replace("/usr/sbin/elysium-console --artwork", "true")
        for name, content in fixtures.items():
            (root / name).write_text(content)
            source = source.replace("/proc/" + name, str(root / name))
        cls.screen.write_text(source)
        cls.welcome = root / "console"
        cls.welcome.write_text((FILES / "elysium-console").read_text().replace(
            "/usr/share/elysium/terminal/", str(root) + "/"))
        for asset in FILES.glob("elysium-banner-*"):
            (root / asset.name.removeprefix("elysium-")).symlink_to(asset)

    def render(self, program, argument, mode, columns, color, *, redirected_input=False):
        import termios
        master, slave = os.openpty()
        try:
            termios.tcsetwinsize(slave, (24, columns))
            subprocess.run([*self.shell, str(program), argument],
                           stdin=subprocess.DEVNULL if redirected_input else slave, stdout=slave,
                           stderr=subprocess.PIPE, check=True, timeout=5,
                           env={**os.environ, "TERM": "xterm", "TEST_TERMINAL_LANGUAGE": mode,
                                "NO_COLOR": "" if color else "1"})
            os.set_blocking(master, False)
            output = bytearray()
            while True:
                try:
                    output.extend(os.read(master, 8192))
                except BlockingIOError:
                    break
            return output.decode().splitlines()
        finally:
            os.close(slave)
            os.close(master)

    def metric_rows(self, mode, columns, color):
        lines = self.render(self.screen, "--once", mode, columns, color)
        values = [value for row in ROWS for value in (row[2], row[5])]
        metrics = [line for line in lines if any(v in line for v in values)]
        self.assertTrue(metrics)
        self.assertEqual(bool(SGR.search(metrics[0])), color)
        return [SGR.sub("", line) for line in metrics]

    def label_pattern(self, zh, en, mode):
        label = en if mode == "ascii" else zh
        if mode == "vt":
            label = label.translate(self.vt_labels)
        return r" +".join(re.escape(word) for word in label.split())

    def heading(self, program, argument, mode, columns, *, redirected_input=False):
        lines = [SGR.sub("", line) for line in self.render(program, argument, mode, columns, True,
                                                           redirected_input=redirected_input)]
        rules = [i for i, line in enumerate(lines) if RULE.fullmatch(line)]
        self.assertEqual(len(rules), 2, lines)
        start, end = rules
        self.assertEqual(lines[start], lines[end])
        return lines[start:end]

    def test_heading(self):
        # 48 is the compact-artwork boundary; 30 forces all translations to wrap.
        for columns in (160, 80, 48, 30, 17, 16):
            for mode in ("utf8", "vt", "ascii"):
                with self.subTest(columns=columns, mode=mode):
                    panel = self.heading(self.screen, "--once", mode, columns)
                    self.assertEqual(panel, self.heading(self.welcome, "--welcome", mode, columns))
                    rule, *title = panel
                    x = len(rule) - len(rule.lstrip())
                    width = len(rule.strip())
                    self.assertEqual(x, 2)
                    self.assertLessEqual(x + width, columns - 1)
                    self.assertLessEqual(width, 69)
                    if columns >= 80:
                        self.assertEqual(width, 69)
                        self.assertEqual(len(title), 1)
                    if columns <= 30:
                        self.assertGreater(len(title), 1)
                    self.assertTrue(title)
                    for line in title:
                        self.assertTrue(line.strip())
                        left = len(line) - len(line.lstrip()) - x
                        right = x + width - cell_offset(line, len(line.rstrip()))
                        self.assertGreaterEqual(min(left, right), 0)
                        self.assertLessEqual(abs(left - right), 1, line)
                    words = [line.strip() for line in title]
                    if mode == "ascii":
                        self.assertEqual(" ".join(words), EN_TITLE)
                        self.assertNotIn("-", words)
                    else:
                        expected = ZH_TITLE if mode == "utf8" else ZH_TITLE.translate(self.vt_labels)
                        self.assertEqual("".join("".join(words).split()), "".join(expected.split()))
                        if columns >= 80:
                            self.assertEqual(words, [expected])
                        comma = "，" if mode == "utf8" else "，".translate(self.vt_labels)
                        self.assertFalse(any(word.startswith(comma) for word in words), words)
                        self.assertNotIn("·", words)
                        if mode == "vt":
                            for word in words:
                                # Every left-half slot must be immediately followed by its right half.
                                cells = [ord(ch) for ch in word if 0xf100 <= ord(ch) <= 0xf1ff]
                                self.assertEqual(len(cells) % 2, 0)
                                self.assertTrue(all(a % 2 == 0 and b == a + 1
                                                    for a, b in zip(cells[::2], cells[1::2])))

    def test_heading_uses_output_width_with_redirected_input(self):
        for program, argument in [(self.screen, "--once"), (self.welcome, "--welcome")]:
            with self.subTest(argument=argument):
                panel = self.heading(program, argument, "utf8", 30)
                self.assertEqual(panel, self.heading(program, argument, "utf8", 30,
                                                     redirected_input=True))

    def test_wide(self):
        for mode in ("ascii", "utf8", "vt"):
            with self.subTest(mode=mode):
                lines = self.metric_rows(mode, 88, False)
                self.assertEqual(lines, self.metric_rows(mode, 88, True))
                self.assertEqual(len(lines), 3)
                offsets = []
                for line, (left, left_en, value, right, right_en, other) in zip(lines, ROWS):
                    fields = (self.label_pattern(left, left_en, mode), re.escape(value),
                              self.label_pattern(right, right_en, mode), re.escape(other))
                    matches = [re.search(field, line) for field in fields]
                    self.assertTrue(all(matches), line)
                    positions = tuple(cell_offset(line, match.start()) for match in matches)
                    self.assertEqual(tuple(sorted(positions)), positions)
                    offsets.append(positions)
                self.assertEqual(offsets, [offsets[0]] * 3)

    def test_narrow(self):
        for mode in ("ascii", "utf8", "vt"):
            with self.subTest(mode=mode):
                lines = self.metric_rows(mode, 87, False)
                self.assertEqual(len(lines), 6)
                for left, left_en, value, right, right_en, other in ROWS:
                    for label, en, expected_value in ((left, left_en, value), (right, right_en, other)):
                        pattern = self.label_pattern(label, en, mode)
                        self.assertEqual(len([line for line in lines if re.search(pattern, line)
                                              and expected_value in line]), 1)


if __name__ == "__main__":
    unittest.main()
