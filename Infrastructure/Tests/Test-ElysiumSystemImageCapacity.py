#!/usr/bin/env python3
"""Run native image/signature tests in a small crate, without building elysiumd."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile


PROJECT = Path(__file__).resolve().parents[2]
SOURCE = PROJECT / 'crates/elysiumd/src'


def function(text, name):
    start = text.index('fn ' + name + '(')
    brace = text.index('{', start)
    depth = 1
    end = brace + 1
    while depth:
        depth += (text[end] == '{') - (text[end] == '}')
        end += 1
    return text[start:end]


def main():
    install = (SOURCE / 'system_update_install.rs').read_text(encoding='utf-8')
    bundle = SOURCE / 'system_update_bundle.rs'
    bundle_text = bundle.read_text(encoding='utf-8')
    payload_constant = re.search(r'pub const ROOT_BYTES: u64 = [^;]+;', bundle_text).group()
    slot_constant = re.search(r'const MAX_ROOT_SLOT_BYTES: u64 = [^;]+;', install).group()
    capacity = function(install, 'valid_root_slot_capacity')
    test = function(install, 'inactive_root_slot_capacity_is_bounded_and_mib_aligned')
    with tempfile.TemporaryDirectory(prefix='image-capacity-check-', dir=PROJECT / '.tmp') as temporary:
        work = Path(temporary)
        if not work.resolve().is_relative_to((PROJECT / '.tmp').resolve()):
            raise ValueError('test workspace escaped project temporary directory')
        (work / 'Cargo.toml').write_text('''[package]
name = "elysium-image-capacity-check"
version = "0.0.0"
edition = "2024"
[workspace]
[lib]
path = "lib.rs"
[dependencies]
serde = { version = "=1.0.229", features = ["derive"] }
serde_json = "=1.0.151"
sha2 = "=0.10.9"
ed25519-dalek = { version = "=3.0.0", default-features = false, features = ["fast", "zeroize"] }
''', encoding='utf-8')
        (work / 'lib.rs').write_text(
            '#![allow(dead_code)]\n'
            f'#[path = "{bundle.as_posix()}"]\npub mod system_update_bundle;\n'
            + payload_constant + '\n' + slot_constant + '\n' + capacity + '\n'
            + '#[cfg(test)]\nmod slot_tests {\nuse super::*;\n#[test]\n' + test + '\n}\n',
            encoding='utf-8')
        compiler_temp = work / 'compiler-temp'
        compiler_temp.mkdir()
        environment = {key: value for key, value in os.environ.items()
                       if key.upper() not in ('TMP', 'TEMP')}
        environment.update(TMP=str(compiler_temp), TEMP=str(compiler_temp))
        result = subprocess.run([
            'cargo', 'test', '--offline', '--manifest-path', str(work / 'Cargo.toml'),
            '--target-dir', str(PROJECT / 'target'), '--lib', '--', '--skip',
            # Existing whole-disk hashing test allocates a 512 MiB fixture. The
            # focused run keeps metadata/crypto tests only and creates no IMG.
            'same_img_verifies_whole_disk_and_extracts_only_authenticated_payloads',
        ], capture_output=True, text=True, encoding='utf-8', errors='replace', env=environment)
        print(result.stdout, end='')
        print(result.stderr, end='', file=sys.stderr)
        result.check_returncode()


if __name__ == '__main__':
    main()
