"""Build a UEFI development image from a verified OpenWrt image."""
import argparse, hashlib, json, re, struct, subprocess, uuid, urllib.request
from pathlib import Path
from elysium_root_growth import prepare_root_for_online_growth

MIN_DATA_MIB = 128
MAX_DATA_MIB = 50 * 1024
MAX_IMAGE_BYTES = 64 * 1024**3

def image_geometry(root_slot_mib=512, data_mib=128, single_root=False):
    root_limit = 32768 if single_root else 16384
    if not 512 <= root_slot_mib <= root_limit:
        raise ValueError(f'root partition size must be between 512 and {root_limit} MiB')
    if not MIN_DATA_MIB <= data_mib <= MAX_DATA_MIB:
        raise ValueError(f'development Data size must be between {MIN_DATA_MIB} and {MAX_DATA_MIB} MiB')
    roots = ('system',) if single_root else ('A', 'B')
    total_bytes = (66 + len(roots) * root_slot_mib + data_mib) * 1024**2
    if total_bytes > MAX_IMAGE_BYTES:
        raise ValueError('image exceeds the 64 GiB authenticated image limit')
    root_start = 65 * 2048
    root_sectors = root_slot_mib * 2048
    definitions = [
        ('efi', 2048, 64 * 2048, 'EF00'),
        *((name, root_start + i * root_sectors, root_sectors, '8300') for i, name in enumerate(roots)),
        ('data', root_start + len(roots) * root_sectors, data_mib * 2048, '8300'),
    ]
    # One MiB before EFI and one after Data retain the existing GPT geometry.
    return total_bytes, definitions

def source_geometry(source, max_root_mib=512):
    with source.open('rb') as f:
        f.seek(512)
        header = f.read(512)
        if header[:8] != b'EFI PART':
            raise ValueError('GPT image required')
        offset = struct.unpack_from('<Q', header, 72)[0]
        count, size = struct.unpack_from('<II', header, 80)
        if count > 128 or size != 128:
            raise ValueError('unsupported GPT table')
        f.seek(offset * 512)
        entries = f.read(count * size)
    parts = [struct.unpack_from('<QQ', entries, i * size + 32) for i in range(2)]
    root_size = (parts[1][1] - parts[1][0] + 1) * 512
    if (not 512 <= max_root_mib <= 32768 or not (512 << 20) <= root_size <= (max_root_mib << 20)
            or root_size % (1 << 20) or parts[1][0] <= parts[0][1]
            or (parts[1][1] + 1) * 512 > source.stat().st_size):
        raise ValueError('source root filesystem does not fit the target system partition')
    return parts[0][0] * 512, parts[1][0] * 512, root_size

def sha(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda: f.read(1024 * 1024), b''):
            h.update(b)
    return h.hexdigest()

def run(*args):
    return subprocess.check_output([str(v) for v in args], stderr=subprocess.STDOUT).decode()

def sparse_copy(source, target, start=0, length=None):
    with source.open('rb') as src, target.open('wb') as dst:
        src.seek(start)
        left = length if length is not None else source.stat().st_size
        while left:
            b = src.read(min(left, 1024 * 1024))
            if not b:
                raise ValueError('truncated partition')
            if b.strip(b'\x00'):
                dst.write(b)
            else:
                dst.seek(len(b), 1)
            left -= len(b)
        dst.truncate()

def region_copy(source, target, offset):
    with source.open('rb') as src, target.open('r+b') as dst:
        dst.seek(offset)
        for b in iter(lambda: src.read(1024 * 1024), b''):
            if b.strip(b'\x00'):
                dst.write(b)
            else:
                dst.seek(len(b), 1)

def valid_update_base_url(value):
    if not value.startswith('https://') or not value.isascii() or len(value) > 512:
        return False
    authority, slash, path = value[8:].partition('/')
    host, colon, port = authority.partition(':')
    if len(host) > 253 or not all(
        re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
        for label in host.split('.')
    ):
        return False
    if colon and (not re.fullmatch(r'[0-9]+', port) or not 1 <= int(port) <= 65535):
        return False
    return not slash or all(
        part not in ('.', '..') and re.fullmatch(r'[A-Za-z0-9._-]+', part)
        for part in path.split('/')
    )

def single_grub_config(system_id):
    template = Path(__file__).resolve().parents[1] / 'package/elysiumd/files/elysium-single-grub.cfg'
    return template.read_text(encoding='ascii').replace('@SYSTEM_PARTUUID@', system_id)

def ab_grub_config(work, tools, ids):
    for filename, value in [('active.env', 'active_slot=A'), ('trial.env', 'trial_slot=')]:
        env = work / 'boot/grub' / filename
        run(tools / 'grub-editenv', env, 'create')
        run(tools / 'grub-editenv', env, 'set', value)
    text = """serial --unit=0 --speed=115200 --word=8 --parity=no --stop=1 --rtscts=off
terminal_input console serial; terminal_output console serial
search --label kernel --set=root
set active_slot=A
set trial_slot=
load_env -f /boot/grub/active.env active_slot
load_env -f /boot/grub/trial.env trial_slot
set selected_slot=$active_slot
if [ "$selected_slot" != "B" ]; then set selected_slot=A; fi
if [ "$trial_slot" = "A" ]; then set trial_slot=; if save_env -f /boot/grub/trial.env trial_slot; then set selected_slot=A; fi; fi
if [ "$trial_slot" = "B" ]; then set trial_slot=; if save_env -f /boot/grub/trial.env trial_slot; then set selected_slot=B; fi; fi
set default=$selected_slot
set timeout=3
"""
    for name in ['A', 'B']:
        text += f'menuentry "Elysium OS {name}" --id {name} {{\n linux /boot/vmlinuz-{name} root=PARTUUID={ids[name]} rootwait gpt quiet loglevel=3 console=tty1 console=ttyS0,115200n8 consoleblank=0 noinitrd elysium.slot={name} elysium.layout=ab-v1\n}}\n'
    text += f'''menuentry "Elysium OS Safe boot (confirmed slot)" --hotkey s --id safe {{
 if [ "$active_slot" = "B" ]; then
  linux /boot/vmlinuz-B root=PARTUUID={ids['B']} rootwait gpt console=tty1 console=ttyS0,115200n8 consoleblank=0 noinitrd elysium.slot=B elysium.layout=ab-v1 elysium.boot=safe
 else
  linux /boot/vmlinuz-A root=PARTUUID={ids['A']} rootwait gpt console=tty1 console=ttyS0,115200n8 consoleblank=0 noinitrd elysium.slot=A elysium.layout=ab-v1 elysium.boot=safe
 fi
}}
'''
    return text

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--manifest', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--update-public-key', type=Path)
    ap.add_argument('--image-signing-key', type=Path, help='Sign this same bootable IMG for online upload')
    ap.add_argument('--single-root', action='store_true', help='Use the EFI, system and Data layout')
    ap.add_argument('--online-only', action='store_true',
                    help='Omit factory-only content for an online upload')
    ap.add_argument('--release-counter', type=int)
    ap.add_argument('--update-base-url', help='Preconfigure an HTTPS base URL for the signed update channel')
    ap.add_argument('--root-slot-mib', type=int, default=512,
                    help='Capacity of each system partition in MiB, including room for installed applications')
    ap.add_argument(
        '--data-mib',
        type=int,
        default=MIN_DATA_MIB,
        help=f'Data partition size in MiB ({MIN_DATA_MIB}-{MAX_DATA_MIB})',
    )
    ap.add_argument('--data-growth', action='store_true')
    ap.add_argument('--configurable-install', action='store_true',
                    help='Prepare the root filesystems for a PE-selected partition layout')
    ap.add_argument('--fixture-ssh-public-key', type=Path)
    a = ap.parse_args()
    if a.configurable_install and (not a.data_growth or a.online_only):
        ap.error('configurable PE installation requires a factory image and data growth support')
    if a.image_signing_key is not None and (a.update_public_key is None or a.release_counter is None):
        ap.error('image signing requires the installed public key and release counter')
    if a.online_only and a.image_signing_key is None:
        ap.error('online-only images must be signed')
    if a.update_base_url is not None:
        if not valid_update_base_url(a.update_base_url):
            ap.error('update base URL must be a canonical HTTPS address')
        if a.update_public_key is None or a.release_counter is None:
            ap.error('update base URL requires a signing public key and installed release counter')
    project = Path(__file__).resolve().parents[3]
    m = json.loads(a.manifest.read_bytes())
    try:
        total, definitions = image_geometry(a.root_slot_mib, a.data_mib, a.single_root)
    except ValueError as error:
        ap.error(str(error))
    if m.get('configurationSchema') != 2:
        raise ValueError('new factory images require configuration schema 2')
    source = a.manifest.parent / m['image']['filename']
    if m['status'] != 'BUILT' or not m['development'] or (not source.resolve().is_relative_to(project / '.tmp')) or (not source.is_file()) or (sha(source) != m['image']['sha256']):
        raise ValueError('verified development image under workspace .tmp is required')
    out = a.output.resolve()
    if not out.is_relative_to(project / '.tmp') or out.exists():
        raise ValueError('output must be a new directory under workspace .tmp')
    if len(out.name) > 128 or any((c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-' for c in out.name)):
        raise ValueError('output directory name must use the safe build subset')
    if (a.update_public_key is None) != (a.release_counter is None):
        raise ValueError('update public key and installed counter must be supplied together')
    if a.update_public_key is not None:
        if not a.update_public_key.is_file() or a.update_public_key.is_symlink() or a.update_public_key.stat().st_size != 32 or not 0 < a.release_counter <= 2**64 - 1:
            raise ValueError('32-byte update public key and positive u64 counter required')
    out.mkdir()
    work = Path('/root/.cache/elysium-ab-images') / out.name
    if work.exists():
        raise ValueError('Linux staging directory already exists')
    work.mkdir(parents=True)
    tools = Path('/root/.cache/elysium-imagebuilders/openwrt-imagebuilder-25.12.5-x86-64.Linux-x86_64/staging_dir/host/bin')
    esp_start, root_start, root_size = source_geometry(source, a.root_slot_mib if a.single_root else 512)
    source_before = sha(source)
    fixture_key = None
    if a.fixture_ssh_public_key is not None:
        if a.fixture_ssh_public_key.is_symlink() or not a.fixture_ssh_public_key.is_file() or a.fixture_ssh_public_key.stat().st_size > 1024:
            raise ValueError('fixture public key must be a small plain file')
        fixture_key = a.fixture_ssh_public_key.read_text().strip() + '\n'
        if not fixture_key.startswith('ssh-ed25519 ') or len(fixture_key.splitlines()) != 1:
            raise ValueError('one Ed25519 fixture public key required')
    run(tools / 'mcopy', '-s', '-i', f'{source}@@{esp_start}', '::/efi', work / 'efi')
    run(tools / 'mcopy', '-s', '-i', f'{source}@@{esp_start}', '::/boot', work / 'boot')
    roots = ('system',) if a.single_root else ('A', 'B')
    if not a.single_root:
        for slot in roots:
            (work / f'boot/vmlinuz-{slot}').write_bytes((work / 'boot/vmlinuz').read_bytes())
        (work / 'boot/vmlinuz').unlink()
    ids = {name: str(uuid.uuid4()) for name in ('disk', 'efi', *roots, 'data')}
    flavor = 'single' if a.single_root else 'ab'
    disk = out / f'elysium-os-x86-64-uefi-{flavor}-development.img'
    with disk.open('xb') as f:
        f.truncate(total)
    commands = ['sgdisk', '-o', f"--disk-guid={ids['disk']}"]
    for i, (name, start, sectors, kind) in enumerate(definitions, 1):
        commands.extend([f'-n{i}:{start}:+{sectors}', f'-t{i}:{kind}', f'-c{i}:Elysium-{name}', f'-u{i}:{ids[name]}'])
    commands.append(disk)
    run(*commands)
    layout = {'schemaVersion': 1, 'layout': f'elysium-{flavor}-v1-development', 'diskGuid': ids['disk'], 'partitions': {name: {'partuuid': ids[name], 'startSector': start, 'sectors': sectors} for name, start, sectors, _ in definitions}, 'rootImageSha256': m['image']['sha256'], 'development': True, 'bootMetadata': 'single-root-v1' if a.single_root else 'split-env-v1'}
    if a.data_growth:
        layout['dataGrowth'] = True
    layout_file = work / 'ab-layout.json'
    layout_file.write_text(json.dumps(layout, indent=2) + '\n')
    install_layout = {}
    if a.configurable_install:
        # One regular ext4 data block per root. The PE writer verifies the
        # original contents before personalizing this fixed-length JSON file.
        encoded = json.dumps(layout, separators=(',', ':')).encode('ascii')
        if len(encoded) >= 4096:
            raise ValueError('installed layout exceeds one filesystem block')
        layout_file.write_bytes(encoded.ljust(4095, b' ') + b'\n')
    root_growth = {}
    for name in roots:
        rootfs = work / f'root-{name}.img'
        sparse_copy(source, rootfs, root_start, root_size)
        root_growth[name] = prepare_root_for_online_growth(rootfs, root_size)
        if not run('debugfs', '-R', 'cat /usr/share/elysium/access-policy-v1', rootfs).endswith('elysium-access-policy-v1\n'):
            raise ValueError('configuration schema 2 requires secure access support')
        if fixture_key is not None:
            key_file = work / 'fixture-authorized-keys'
            key_file.write_text(fixture_key)
            policy_file = work / 'fixture-access-policy.json'
            policy_file.write_text('{"schemaVersion":1,"ssh":"keyOnly"}\n')
            run('debugfs', '-w', '-R', 'mkdir /etc/dropbear', rootfs)
            run('debugfs', '-w', '-R', f'write {key_file} /etc/dropbear/authorized_keys', rootfs)
            run('debugfs', '-w', '-R', 'set_inode_field /etc/dropbear/authorized_keys mode 0100600', rootfs)
            run('debugfs', '-w', '-R', 'rm /etc/elysium/access-policy.json', rootfs)
            run('debugfs', '-w', '-R', f'write {policy_file} /etc/elysium/access-policy.json', rootfs)
            run('debugfs', '-w', '-R', 'set_inode_field /etc/elysium/access-policy.json mode 0100600', rootfs)
        if a.data_growth and not run('debugfs', '-R', 'cat /usr/share/elysium/data-growth-v1', rootfs).endswith('elysium-data-growth-v1\n'):
            raise ValueError('data growth requires a compatible native package marker')
        # Same filesystem identity used by native prepare and the root grower.
        run('tune2fs', '-U', ids[name], '-L', f'Elysium-{name}', rootfs)
        run('debugfs', '-w', '-R', f'write {layout_file} /etc/elysium/ab-layout.json', rootfs)
        if a.configurable_install:
            output = run('debugfs', '-R', 'bmap /etc/elysium/ab-layout.json 0', rootfs)
            block = int(output.strip().splitlines()[-1])
            with rootfs.open('rb') as src:
                src.seek(block * 4096)
                if block <= 0 or src.read(4096) != layout_file.read_bytes():
                    raise ValueError(f'could not verify the ext4 layout block in root {name}')
            install_layout[name] = block * 4096
        if a.update_public_key is not None:
            # Only the public key enters the factory image. No signing material.
            public = work / 'public-key.bin'
            public.write_bytes(a.update_public_key.read_bytes())
            policy = work / 'update-policy.json'
            policy.write_text(json.dumps({'schemaVersion': 1, 'development': True, 'releaseCounter': a.release_counter}) + '\n')
            run('debugfs', '-w', '-R', 'mkdir /etc/elysium/update', rootfs)
            run('debugfs', '-w', '-R', f'write {public} /etc/elysium/update/public-key.bin', rootfs)
            run('debugfs', '-w', '-R', f'write {policy} /etc/elysium/update/policy.json', rootfs)
            if a.update_base_url is not None:
                channel = work / 'update-channel.json'
                channel.write_text(json.dumps({'schemaVersion': 1, 'baseUrl': a.update_base_url}) + '\n')
                run('debugfs', '-w', '-R', f'write {channel} /etc/elysium/update/channel.json', rootfs)
                run('debugfs', '-w', '-R', 'set_inode_field /etc/elysium/update/channel.json mode 0100600', rootfs)
                if not run('debugfs', '-R', 'cat /etc/elysium/update/channel.json', rootfs).endswith(channel.read_text()):
                    raise ValueError('installed update channel differs from its build input')
        if name != 'B' or not a.online_only:
            region_copy(rootfs, disk, layout['partitions'][name]['startSector'] * 512)
    grub_cache = Path('/root/.cache/elysium-ab-grub')
    grub_cache.mkdir(parents=True, exist_ok=True)
    pinned = {'grub-common_2.12-1ubuntu7.3_amd64.deb': '464e7c3a9f261b2120a6755fbf753384669c666a5cc7cd571cf836d6da88373f', 'grub-efi-amd64-bin_2.12-1ubuntu7.3_amd64.deb': '92ae3a846e799aea52e980e9761ac638ab79fc800e789928e9a6d713067e108e'}
    grub_root = grub_cache / 'root'
    for name, expected in pinned.items():
        package = grub_cache / name
        if not package.exists():
            partial = package.with_suffix('.partial')
            with urllib.request.urlopen('https://archive.ubuntu.com/ubuntu/pool/main/g/grub2/' + name, timeout=30) as remote, partial.open('xb') as dest:
                downloaded = 0
                while True:
                    block = remote.read(1024 * 1024)
                    if not block:
                        break
                    downloaded += len(block)
                    if downloaded > 8 * 1024 ** 2:
                        raise ValueError('GRUB input exceeds its development download limit')
                    dest.write(block)
            if sha(partial) != expected:
                raise ValueError('GRUB package checksum differs')
            partial.rename(package)
        if sha(package) != expected:
            raise ValueError('GRUB package checksum differs')
        run('dpkg-deb', '-x', package, grub_root)
    early = work / 'early.cfg'
    early.write_text('search --label kernel --set=root\nset prefix=($root)/boot/grub\nnormal\n')
    run(grub_root / 'usr/bin/grub-mkimage', '-d', grub_root / 'usr/lib/grub/x86_64-efi', '-O', 'x86_64-efi', '-p', '/boot/grub', '-c', early, '-o', work / 'efi/boot/bootx64.efi', 'part_gpt', 'fat', 'ext2', 'normal', 'configfile', 'linux', 'boot', 'serial', 'terminal', 'echo', 'test', 'loadenv', 'search', 'search_label', 'reboot', 'halt')
    text = single_grub_config(ids['system']) if a.single_root else ab_grub_config(work, tools, ids)
    (work / 'boot/grub/grub.cfg').write_text(text)
    esp = work / 'efi.img'
    with esp.open('xb') as f:
        f.truncate(64 * 1024 ** 2)
    run(tools / 'mkfs.fat', '-F', '16', '-n', 'kernel', esp)
    run(tools / 'mcopy', '-s', '-i', esp, work / 'efi', '::/')
    run(tools / 'mcopy', '-s', '-i', esp, work / 'boot', '::/')
    region_copy(esp, disk, layout['partitions']['efi']['startSector'] * 512)
    data = work / 'data.img'
    with data.open('xb') as f:
        f.truncate(a.data_mib * 1024 ** 2)
    run('mke2fs', '-q', '-t', 'ext4', '-L', 'Elysium-data', '-U', ids['data'], data)
    region_copy(data, disk, layout['partitions']['data']['startSector'] * 512)
    if sha(source) != source_before:
        raise ValueError('source image changed')
    receipt = {'schemaVersion': 1, 'status': 'BUILT', 'development': True, 'package': m['package'], 'image': {'filename': disk.name, 'sha256': sha(disk), 'bytes': total}, 'layout': layout, 'inputManifestSha256': sha(a.manifest), 'sourceImageSha256': source_before, 'workDirectory': str(work), 'bootloader': 'Ubuntu GRUB 2.12-1ubuntu7.3 private extracted tools/modules', 'bootloaderSha256': sha(work / 'efi/boot/bootx64.efi'), 'bootloaderPackages': pinned, 'installedReleaseCounter': str(a.release_counter) if a.release_counter is not None else None}
    if not a.single_root:
        receipt['trialProtocol'] = 'one-shot trial cleared by GRUB before boot; without explicit confirmation next boot uses active slot'
        receipt['healthConfirmation'] = 'candidate runtime confirmation required before promotion'
    receipt['configurationSchema'] = 2
    if a.configurable_install:
        receipt['installLayout'] = {'schemaVersion': 1, 'rootFileOffsets': install_layout,
                                    'sourceBlockSha256': sha(layout_file)}
    receipt['rootGrowthNormalization'] = root_growth
    if a.image_signing_key is not None:
        from elysium_system_image import seal_image
        receipt['systemImageUpgrade'] = seal_image(disk, layout, m['package']['version'], a.release_counter,
            a.image_signing_key, a.update_public_key.read_bytes(), root_size)
        receipt['image']['sha256'] = sha(disk)
        if a.online_only:
            receipt['systemImageUpgrade']['sameFileForPeAndOnline'] = False
            receipt['onlineOnly'] = True
    if a.update_base_url is not None:
        receipt['updateChannel'] = {'baseUrl': a.update_base_url, 'sha256': sha(work / 'update-channel.json')}
    receipt['consoleSafeBoot'] = 'one boot using the Safe boot menu entry or hotkey S'
    receipt['sshDefault'] = 'disabled' if fixture_key is None else 'keyOnly'
    if fixture_key is not None:
        receipt['fixtureAccess'] = {'testOnly': True, 'publicKeySha256': hashlib.sha256(fixture_key.encode()).hexdigest()}
    (out / 'image.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps(receipt['image']))
if __name__ == '__main__':
    main()
