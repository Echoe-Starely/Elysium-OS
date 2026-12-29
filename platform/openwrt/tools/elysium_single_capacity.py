"""Single-system release sizing and signed local application selection."""
import gzip
import hashlib
import json
import lzma
import re
import shutil
import stat

MIB = 1 << 20
MIN_PAYLOAD = 512 * MIB
MAX_PAYLOAD = 32 << 30
STEP = 16 * MIB
MIN_CARRY = 52 * MIB
ENGINE_LIMIT = 480 * MIB


def require(ok, message):
    if not ok:
        raise ValueError(message)


def regular(path):
    info = path.lstat()
    require(path.resolve() == path and stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
            f'expected a single regular file: {path.name}')
    return info.st_size


def version(value):
    require(isinstance(value, str) and re.fullmatch(r'(0|[1-9][0-9]{0,9})(\.(0|[1-9][0-9]{0,9})){2}', value),
            'expected a three-part application version')
    result = tuple(int(part) for part in value.split('.'))
    require(max(result) <= 0xffffffff, 'application version out of range')
    return result


def select_apps(arguments, inspect):
    """Choose by authenticated version and counter, never by timestamp or lexical order."""
    manual = arguments.world is not None or arguments.chat is not None
    require(not manual or (arguments.world and arguments.chat and not arguments.app_releases),
            'supply --app-releases or a complete explicit pair of signed application files')
    if not manual:
        directory = (arguments.app_releases or arguments.base.resolve().parent.parent).resolve()
    selected = {}
    for app in ('world', 'chat'):
        candidates = []
        if manual:
            paths = [(getattr(arguments, app).absolute(), None)]
        else:
            prefix = 'Elysium-' + app.capitalize() + '-'
            paths = [(folder / ('elysium-' + app + '.elyapp'), folder.name[len(prefix):-len('-GitHub')])
                     for folder in directory.glob(prefix + '*-GitHub')
                     if re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', folder.name[len(prefix):-len('-GitHub')])]
        for file, advertised in paths:
            require(0 < regular(file) <= 72 * MIB, 'invalid application file size')
            meta = inspect(file, app)
            require(advertised is None or advertised == meta['version'],
                    f'{app} directory and signed version differ')
            candidates.append((version(meta['version']), meta['counter'], file, meta))
        require(candidates, f'no signed {app} releases found')
        candidates.sort(key=lambda item: item[0])
        for left, right in zip(candidates, candidates[1:]):
            require(left[0] < right[0] and left[1] < right[1], f'inconsistent signed {app} release order')
        _, _, file, meta = candidates[-1]
        setattr(arguments, app, file)
        selected[app] = meta
        print(f"Selected {app} {meta['version']} (counter {meta['counter']})")
    return selected


def migration_reserve(apps, requested_mib):
    # The archive on disk is compressed. Migration writes the actual code
    # plus sealed receipts, configuration and ext4 allocation overhead.
    require(0 <= requested_mib <= MAX_PAYLOAD // MIB, 'invalid migration reserve')
    native = sum(meta['legacy'] for meta in apps.values())
    return max(MIN_CARRY, requested_mib * MIB, (4 + (native + MIB - 1) // MIB) * MIB)


def factory_sizes(payload, requested_mib):
    """Size a new disk independently of an existing device's immutable GPT."""
    require(MIN_PAYLOAD <= payload <= MAX_PAYLOAD and payload % MIB == 0,
            'invalid factory payload')
    size = payload // MIB
    # New factory disks keep working space beyond the signed root.
    slot = requested_mib if requested_mib is not None else min(MAX_PAYLOAD // MIB, size + 128)
    require(size <= slot <= MAX_PAYLOAD // MIB, 'system payload does not fit the requested factory slot')
    # Budget a dense download and a configured copy up to the next 128 MiB
    # of growth. Include firmware headers, initial application data and the
    # staging reserve. ext4 metadata and reserved blocks reduce f_bavail, so
    # allow one eighth of the partition for them and round up to 16 MiB.
    future = min(slot, size + 128)
    required = 2 * future + 256
    data = ((required * 8 + 7 * 16 - 1) // (7 * 16)) * 16
    require(data <= min(50 * 1024, 64 * 1024 - 66 - slot),
            'factory disk cannot fit the system and its update workspace')
    return slot, data


def next_capacity(current, free, needed, limit):
    """Each expansion leaves a small allowance for newly allocated ext4 metadata."""
    require(MIN_PAYLOAD <= current <= limit <= MAX_PAYLOAD and current % MIB == limit % MIB == 0,
            'unsupported system capacity')
    if free >= needed:
        return current
    gap = needed - free
    target = min(limit, ((current + gap + 4 * MIB + STEP - 1) // STEP) * STEP)
    require(target > current, 'insufficient system space for applications and migration reserve')
    return target


def engine_identity(stream, record):
    size = record['engineBytes']
    require(0 < size <= ENGINE_LIMIT, 'invalid browser engine bounds')
    digest = hashlib.sha256()
    while size:
        chunk = stream.read(min(size, MIB))
        require(chunk, 'truncated browser engine')
        size -= len(chunk)
        digest.update(chunk)
    require(not stream.read(1) and digest.hexdigest() == record['engineSha256'],
            'browser engine size or digest mismatch')


def compact_engine(root, scratch):
    """Transcode only the offline browser seed. Do not alter its signed unpacked identity."""
    folder = root / 'usr/lib/elysium-chat'
    original, compressed = folder / 'browser-engine.gz', folder / 'browser-engine.xz'
    if not original.exists() and not compressed.exists():
        return
    record = json.loads((folder / 'browser-component.json').read_bytes())
    require(0 < record['engineBytes'] <= ENGINE_LIMIT, 'invalid browser engine size')
    if compressed.exists():
        regular(compressed)
        require(not original.exists(), 'ambiguous browser engine')
        with lzma.open(compressed, 'rb') as stream:
            engine_identity(stream, record)
        return
    before = regular(original)
    require(not compressed.is_symlink(), 'unexpected browser seed link')
    for dependency in ('usr/bin/python3', 'usr/lib/liblzma.so.5'):
        require((root / dependency).is_file(), f'missing XZ reader dependency {dependency}')
    temp = scratch / 'browser-engine.xz'
    filters = [{'id': lzma.FILTER_X86}, {'id': lzma.FILTER_LZMA2, 'preset': 8, 'dict_size': 32 * MIB}]
    with gzip.open(original, 'rb') as src, lzma.open(temp, 'xb', filters=filters) as dst:
        remaining = record['engineBytes']
        while remaining:
            chunk = src.read(min(remaining, MIB))
            require(chunk, 'truncated browser source')
            dst.write(chunk)
            remaining -= len(chunk)
        require(not src.read(1), 'oversized browser source')
    with lzma.open(temp, 'rb') as stream:
        engine_identity(stream, record)
    # The source is a disposable, unarmed copy. No second engine-sized
    # allocation on this filesystem is required during the conversion.
    original.unlink()
    with temp.open('rb') as src, compressed.open('xb') as dst:
        shutil.copyfileobj(src, dst, MIB)
    with lzma.open(compressed, 'rb') as stream:
        engine_identity(stream, record)
    print(f'Browser seed: {before} -> {compressed.stat().st_size} bytes, original digest verified')


def install_seed_reader(root, files):
    # Base releases have different cache locking, namespaces and browser
    # versions. Adapt only the seed reader and retain their activation logic.
    target = root / 'usr/lib/elysium-chat'
    if not (target / 'browser-engine.xz').exists():
        return
    runner = target / 'browser-runner'
    regular(runner)
    text = runner.read_text()
    marker = 'read_browser_seed() {'
    if marker not in text:
        if 'seed="$files/browser-$4.gz"' in text:
            test = 'if [ ! -L "$seed" ] && [ -f "$seed" ]; then'
        else:
            test = 'if [ -f "$seed" ] && [ ! -L "$seed" ]; then'
        require(text.count('acquire() {') == text.count(test) == text.count('gzip -dc "$seed"') == 1,
                'unknown browser seed reader')
        helper = '''read_browser_seed() {
    case "$1" in
        "$files/browser-engine.xz") /usr/bin/python3 -IBS "$files/read-xz" "$1" "$2" ;;
        *) gzip -dc "$1" ;;
    esac
}
'''
        text = text.replace('acquire() {', helper + 'acquire() {')
        text = text.replace(test, '[ "$seed" != "$files/browser-engine.gz" ] || seed="$files/browser-engine.xz"\n    ' + test)
        text = text.replace('gzip -dc "$seed"', 'read_browser_seed "$seed" "$limit"')
        runner.write_text(text)
    require(text.count('read_browser_seed "$seed" "$limit"') == 1 and '"$files/read-xz"' in text,
            'incomplete browser reader')
    decoder = target / 'read-xz'
    if decoder.exists() or decoder.is_symlink():
        regular(decoder)
    decoder.write_bytes((files / 'elysium-read-xz').read_bytes().replace(b'\r\n', b'\n'))
    decoder.chmod(0o644)
