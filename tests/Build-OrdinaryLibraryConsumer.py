"""Build the small, disposable OpenWrt HTTP/netlink consumer with the existing SDK."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    output = args.output.resolve()
    if not output.is_relative_to(project / '.tmp') or output.exists():
        raise ValueError('output must be a new directory under the project .tmp')
    sdk = args.sdk.resolve(strict=True)
    target = sdk / 'staging_dir/target-x86_64_musl'
    toolchain, = (sdk / 'staging_dir').glob('toolchain-x86_64_gcc-14.3.0_musl')
    compiler = toolchain / 'bin/x86_64-openwrt-linux-musl-gcc'
    readelf = toolchain / 'bin/x86_64-openwrt-linux-musl-readelf'
    source = project / 'tests/ordinary-library-consumer.c'
    output.mkdir(mode=0o700)
    executable = output / 'ordinary-library-consumer'
    command = [str(compiler), '-std=c11', '-D_GNU_SOURCE', '-Os', '-s', '-Wall', '-Wextra', '-Werror',
        '-I', str(target / 'usr/include/libnl-tiny'), '-L', str(target / 'usr/lib'),
        '-Wl,-rpath-link,' + str(target / 'usr/lib'), str(source), '-l:libnl-tiny.so.1', '-o', str(executable)]
    subprocess.run(command, env=dict(os.environ, STAGING_DIR=str(target)), check=True, timeout=60)
    dynamic = subprocess.check_output([str(readelf), '-d', str(executable)], text=True, timeout=10)
    program = subprocess.check_output([str(readelf), '-l', str(executable)], text=True, timeout=10)
    if 'libnl-tiny.so.1' not in dynamic or '/lib/ld-musl-x86_64.so.1' not in program:
        raise ValueError('consumer does not use the expected native library and interpreter')
    if 'RPATH' in dynamic or 'RUNPATH' in dynamic or executable.stat().st_size > 65536:
        raise ValueError('unexpected consumer size or library search override')
    receipt = {'schemaVersion': 1, 'sourceSha256': sha(source), 'compilerSha256': sha(compiler),
        'librarySha256': sha(target / 'usr/lib/libnl-tiny.so.1'), 'program': executable.name,
        'programSha256': sha(executable), 'programBytes': executable.stat().st_size,
        'headerSha256': {name: sha(target / 'usr/include/libnl-tiny/netlink' / name)
            for name in ('netlink.h', 'socket.h')}, 'dynamic': dynamic, 'programHeaders': program}
    (output / 'consumer.json').write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': 'PASS', 'programSha256': receipt['programSha256'], 'bytes': receipt['programBytes']}))


if __name__ == '__main__':
    main()
