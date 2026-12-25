#!/usr/bin/env python3
"""Run default Linux library tests in separate processes, preserving evidence."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import uuid


def sha256(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def discover(binary, ignored=False):
    command = [str(binary), '--list', '--format', 'terse']
    if ignored:
        command.append('--ignored')
    result = subprocess.run(command, capture_output=True, text=True, timeout=30,
                            check=True)
    names = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        match = re.fullmatch(r'([A-Za-z0-9_:]+): test', line)
        if not match:
            raise ValueError('unrecognized test inventory line: ' + line[:200])
        names.append(match.group(1))
    if len(names) != len(set(names)):
        raise ValueError('duplicate test names')
    return names


def execute(binary, entry, output, timeout):
    index, name = entry
    log = output / f'{index:05}.log'
    started = time.monotonic()
    code, error, pid = None, None, None
    try:
        with log.open('xb') as stream:
            process = subprocess.Popen(
                [str(binary), '--exact', name, '--nocapture', '--test-threads=1'],
                stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
            pid = process.pid
            try:
                code = process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                # Each test starts a new session. Kill its ordinary process
                # group on timeout rather than leaving its helper commands live.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                code = process.wait()
                error = 'timeout'
        # Logs belong to a trusted local test binary, not a product payload.
        # Refuse to load excessive diagnostics into the runner's own memory.
        if log.stat().st_size > 8 * 1024 * 1024:
            error = error or 'test log exceeds 8 MiB inspection bound'
        else:
            text = log.read_text(encoding='utf-8', errors='replace')
            if 'test result: ok. 1 passed; 0 failed; 0 ignored;' not in text:
                error = error or 'missing single-test success result'
    except Exception as failure:
        error = f'{type(failure).__name__}: {failure}'
    return {'name': name, 'status': 'PASS' if code == 0 and error is None else 'FAIL',
            'code': code, 'error': error, 'pid': pid, 'log': log.name,
            'seconds': round(time.monotonic() - started, 3)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', type=Path, help='already built Linux libtest executable')
    parser.add_argument('--jobs', type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument('--timeout', type=float, default=60,
                        help='deadline per test process in seconds (default: 60)')
    args = parser.parse_args()
    if sys.platform != 'linux':
        parser.error('run this tool on Linux (WSL is supported)')
    if not 1 <= args.jobs <= 32 or not 0 < args.timeout <= 300:
        parser.error('jobs must be 1..32 and timeout must be >0 and <=300 seconds')
    binary = args.binary.resolve(strict=True)
    if not binary.is_file() or not os.access(binary, os.X_OK):
        parser.error('binary must be an executable regular file')
    root = next(p for p in Path(__file__).resolve().parents
                if (p / 'Cargo.toml').is_file() and (p / 'Cargo.lock').is_file())
    output = root / '.tmp' / ('linux-library-processes-' +
             time.strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8])
    output.mkdir(parents=True)
    result = {'status': 'FAIL', 'scope': 'developmentLinuxLibraryProcessesOnly',
              'binary': str(binary), 'evidence': str(output), 'jobs': args.jobs,
              'timeoutSeconds': args.timeout, 'oneTestPerProcess': True,
              'threadsPerProcess': 1, 'ignoredTestsExecuted': False,
              'canExecute': False}
    try:
        result['binaryShaBefore'] = sha256(binary)
        all_names = discover(binary)
        ignored = set(discover(binary, ignored=True))
        if not all_names or not ignored <= set(all_names):
            raise ValueError('empty or inconsistent test inventories')
        selected = [name for name in all_names if name not in ignored]
        if not selected:
            raise ValueError('no default tests selected')
        inventory = {'all': all_names, 'selected': selected, 'ignored': sorted(ignored)}
        (output / 'inventory.json').write_text(json.dumps(inventory, indent=2))
        rows = []
        with (output / 'events.jsonl').open('x') as events:
            with ThreadPoolExecutor(max_workers=args.jobs) as executor:
                pending = [executor.submit(execute, binary, item, output, args.timeout)
                           for item in enumerate(selected)]
                for future in as_completed(pending):
                    row = future.result()
                    rows.append(row)
                    events.write(json.dumps(row) + '\n')
                    events.flush()
        failed = [row for row in rows if row['status'] != 'PASS']
        result.update(passed=len(rows) - len(failed), failed=len(failed),
                      ignored=len(ignored), failedCases=failed,
                      binaryShaAfter=sha256(binary))
        if result['binaryShaBefore'] != result['binaryShaAfter']:
            raise ValueError('test executable changed during the run')
        result['status'] = 'PASS' if not failed else 'FAIL'
    except Exception as failure:
        result['error'] = f'{type(failure).__name__}: {failure}'
    (output / 'result.json').write_text(json.dumps(result, indent=2))
    print(json.dumps(result), flush=True)
    return 0 if result['status'] == 'PASS' else 1


if __name__ == '__main__':
    sys.exit(main())
