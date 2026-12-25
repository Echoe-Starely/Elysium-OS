"""Build a private Linux runtime for isolated Elysium RAM maintenance tests."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(block)
    return result.hexdigest()


def dependencies(path):
    result = subprocess.run(['ldd', str(path)], capture_output=True, text=True, timeout=20)
    if result.returncode and 'not a dynamic executable' not in result.stderr:
        raise ValueError(f'cannot resolve dependencies for {path}: {result.stderr}')
    if 'not found' in result.stdout:
        raise ValueError(f'missing dependency for {path}: {result.stdout}')
    paths = []
    for line in result.stdout.splitlines():
        for word in line.split():
            if word.startswith('/'):
                paths.append(Path(word))
                break
    return paths


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--include-fixture-worker', action='store_true')
    args = parser.parse_args()
    output = args.output.absolute()
    if output.exists():
        raise ValueError('output must be a new directory')
    output.mkdir(mode=0o700)
    temporary = tempfile.TemporaryDirectory(prefix='elysium-ram-build-')
    stage = Path(temporary.name)
    payload = stage / 'payload'
    runtime = payload / 'runtime'
    runtime.mkdir(parents=True)
    launchers = payload / 'bin'
    launchers.mkdir()

    interpreter = Path('/usr/bin/python3.12')
    standard = Path('/usr/lib/python3.12')
    loader = Path('/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2')
    for required in (interpreter, standard, loader):
        if not required.exists():
            raise ValueError(f'pinned Ubuntu runtime input missing: {required}')
    shutil.copytree(standard, runtime / standard.relative_to('/'),
                    ignore=shutil.ignore_patterns('__pycache__', '*.pyc', 'test', 'tests'))
    programs = {name: Path(shutil.which(name) or '') for name in
                ('debugfs', 'dumpe2fs', 'tune2fs', 'e2fsck')}
    if any(not path.is_file() or not path.is_absolute() for path in programs.values()):
        raise ValueError('e2fs maintenance programs must be installed locally')
    programs['python3'] = interpreter
    pending = [loader, *programs.values(), *standard.rglob('*.so')]
    copied = set()
    while pending:
        source = pending.pop()
        if source in copied:
            continue
        copied.add(source)
        target = runtime / source.relative_to('/')
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            shutil.copyfile(source, target)
            shutil.copymode(source, target)
        pending.extend(dependencies(source))

    for name, source in programs.items():
        launcher = launchers / name
        launcher.write_text(
            '#!/bin/sh\n'
            'set -eu\n'
            'base=/tmp/elysium-ram-layout/payload/runtime\n'
            'export PYTHONHOME="$base/usr"\n'
            'export PYTHONDONTWRITEBYTECODE=1\n'
            'export PYTHONNOUSERSITE=1\n'
            'exec "$base/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2" '
            '--library-path "$base/lib/x86_64-linux-gnu:$base/usr/lib/x86_64-linux-gnu" '
            f'"$base{source}" "$@"\n')
        launcher.chmod(0o700)
    if args.include_fixture_worker:
        tools = Path(__file__).resolve().parent
        shutil.copyfile(tools / 'Run-ElysiumRamLayoutWorker.py', payload / 'ram_worker.py')
        shutil.copyfile(tools / 'Prototype-ElysiumRamLayout.py', payload / 'prototype_core.py')
        shutil.copyfile(tools / 'Serve-ElysiumRamProbe.py', payload / 'probe_server.py')
        worker = payload / 'worker'
        worker.write_text('#!/bin/sh\nexec /tmp/elysium-ram-layout/payload/bin/python3 /tmp/elysium-ram-layout/payload/ram_worker.py "$@"\n')
        worker.chmod(0o700)
        support = payload / 'support'
        support.mkdir()
        source_files = tools.parent / 'package/elysiumd/files'
        for name in ('elysium-ram-layout', 'elysium-ram-layout-handoff', 'zz-elysium-ram-layout.sh'):
            shutil.copyfile(source_files / name, support / name)
            (support / name).chmod(0o700)
    files = sorted(path for path in payload.rglob('*') if path.is_file())
    checksums = stage / 'SHA256SUMS'
    checksums.write_text(''.join(f'{digest(path)}  {path.relative_to(stage)}\n' for path in files))
    shutil.copyfile(checksums, output / 'SHA256SUMS')
    archive = output / 'runtime.tar.gz'
    def archive_metadata(info):
        info.uid = info.gid = 0
        info.uname = info.gname = 'root'
        return info
    with tarfile.open(archive, 'x:gz') as bundle:
        bundle.add(payload, arcname='payload', filter=archive_metadata)
        bundle.add(checksums, arcname='SHA256SUMS', filter=archive_metadata)
    record = {'schemaVersion': 1, 'purpose': 'isolated-ram-maintenance-runtime',
              'runtimeBytes': sum(path.stat().st_size for path in files),
              'archiveBytes': archive.stat().st_size, 'archiveSha256': digest(archive),
              'fileCount': len(files), 'python': str(interpreter),
              'programs': {name: str(path) for name, path in programs.items()},
              'containsMigrationWorker': args.include_fixture_worker, 'containsRouterCredentials': False}
    (output / 'runtime.json').write_text(json.dumps(record, indent=2) + '\n')
    print(json.dumps(record, indent=2))


if __name__ == '__main__':
    main()
