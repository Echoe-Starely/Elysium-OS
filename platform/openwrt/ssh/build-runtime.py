#!/usr/bin/env python3
"""Build the isolated Elysium SSH password service with the OpenWrt 25.12.5 SDK."""
import argparse
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
SOURCES = {
    'dropbear-2025.89.tar.bz2': '0d1f7ca711cfc336dc8a85e672cab9cfd8223a02fe2da0a4a7aeb58c9e113634',
    'Linux-PAM-1.7.1.tar.xz': '21dbcec6e01dd578f14789eac9024a18941e6f2702a05cf91b28c232eeb26ab0',
}


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def replace_once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f'OpenWrt recipe does not contain the expected single anchor: {old!r}')
    return text.replace(old, new)


def pack(files, target):
    with target.open('xb') as output, gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0) as compressed, tarfile.open(fileobj=compressed, mode='w') as tar:
        for name, (source, mode) in sorted(files.items()):
            info = tarfile.TarInfo(name)
            data = source.read_bytes()
            info.mode, info.size = mode, len(data)
            tar.addfile(info, io.BytesIO(data))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sdk', type=Path, required=True)
    parser.add_argument('--archives', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--server-only', action='store_true', help='compile and inspect the server before the local PAM module is available')
    args = parser.parse_args()
    sdk = args.sdk.resolve(strict=True)
    out = args.output.resolve()
    if os.geteuid() != 0 or os.readlink('/proc/self/ns/mnt') == os.readlink('/proc/1/ns/mnt'):
        raise SystemExit('Run with unshare --mount --propagation private in the Linux SDK environment')
    if sdk.name != 'openwrt-sdk-25.12.5-x86-64_gcc-14.3.0_musl.Linux-x86_64':
        raise SystemExit('The pinned OpenWrt 25.12.5 x86-64 SDK is required')
    for name, expected in SOURCES.items():
        if digest(args.archives/name) != expected:
            raise SystemExit(f'Incorrect upstream archive: {name}')
    out.mkdir(exist_ok=False)
    with (out/'build.log').open('w') as log, tempfile.TemporaryDirectory(prefix='elysium-ssh-sdk-', dir='/var/tmp') as temporary, contextlib.ExitStack() as mounts:
        def run(*command, **kwargs):
            subprocess.run(list(map(str, command)), stdout=log, stderr=subprocess.STDOUT, check=True, **kwargs)

        work = Path(temporary)
        upper, staging, merged = (work/s for s in ['upper','work','merged'])
        for path in [upper, staging, merged]: path.mkdir()
        run('mount', '-t', 'overlay', 'overlay', '-o', f'lowerdir={sdk},upperdir={upper},workdir={staging}', merged)
        mounts.callback(run, 'umount', merged)
        run('mount', '--bind', merged, sdk)
        mounts.callback(run, 'umount', sdk)
        for name in SOURCES: shutil.copyfile(args.archives/name, sdk/'dl'/name)
        run(sdk/'scripts/feeds','install','-p','packages','libpam',cwd=sdk)
        pam_recipe=sdk/'package/feeds/packages/libpam'; dropbear_recipe=sdk/'package/dropbear'
        assert pam_recipe.resolve(strict=True)==sdk/'feeds/packages/libs/libpam'
        shutil.copytree(sdk/'feeds/base_root/package/network/services/dropbear', dropbear_recipe)
        makefile = dropbear_recipe/'Makefile'
        recipe = makefile.read_text()
        assert 'PKG_VERSION:=2025.89\n' in recipe and 'PKG_RELEASE:=3\n' in recipe
        assert 'PKG_VERSION:=1.7.1\n' in (pam_recipe/'Makefile').read_text()
        recipe=replace_once(recipe, '--disable-pam', '--enable-pam')
        recipe=replace_once(recipe, 'DEPENDS:= +USE_GLIBC:libcrypt-compat', 'DEPENDS:= +libpam +USE_GLIBC:libcrypt-compat')
        # The separate key converter is not part of the managed service.
        recipe=replace_once(recipe, '$(eval $(call BuildPackage,dropbearconvert))', '')
        # Reserve a link-time DT_RUNPATH. OpenWrt invokes several nested makes;
        # this literal placeholder avoids re-expanding the loader's $ORIGIN.
        anchor = 'define Package/dropbear\n'
        recipe=replace_once(recipe, anchor, 'TARGET_LDFLAGS += -Wl,-rpath,/ELYSIUM_PRIVATE\n\n' + anchor)
        recipe=replace_once(recipe, 'DB_OPT_COMMON = \\\n', 'DB_OPT_COMMON = \\\n\tDROPBEAR_SVR_PAM_AUTH,1 \\\n\tDROPBEAR_SVR_PASSWORD_AUTH,0 \\\n\tDROPBEAR_SVR_PUBKEY_AUTH,0 \\\n')
        makefile.write_text(recipe)
        shutil.copyfile(HERE/'managed-pam.patch', dropbear_recipe/'patches/999-elysium-managed-pam.patch')
        with (sdk/'.config').open('a') as config: config.write('\nCONFIG_PACKAGE_libpam=y\n')
        for package in ['feeds/packages/libpam','dropbear']:
            print('Building', package, flush=True)
            # Retain original licenses and the unstripped ELF until the private
            # runtime is assembled. The namespace discards the build afterwards.
            run('make', '-j4', 'package/'+package+'/compile', 'V=s', 'NO_DEPS=1', 'CONFIG_AUTOREMOVE=', cwd=sdk)
        target = sdk/'staging_dir/target-x86_64_musl'
        db = sdk/'build_dir/target-x86_64_musl/dropbear-2025.89'
        linux_pam = sdk/'build_dir/target-x86_64_musl/Linux-PAM-1.7.1'
        host_apk = sdk/'staging_dir/host/bin/apk'
        export = work/'apk-files';export.mkdir()
        for name in ['libpam-1.7.1-r5.apk','dropbear-2025.89-r3.apk']:
            archive, = (sdk/'bin').rglob(name)
            run(host_apk, 'extract', '--allow-untrusted', '--destination', export, archive)
        library=(export/'usr/lib/libpam.so.0').resolve(strict=True)
        server=work/'dropbear'
        original=(db/'dropbearmulti').read_bytes()
        reserved=b'/ELYSIUM_PRIVATE\x00'
        assert original.count(reserved)==1, 'Missing or repeated reserved RUNPATH'
        server.write_bytes(original.replace(reserved,b'$ORIGIN/lib\x00'.ljust(len(reserved),b'\x00')))
        run(sdk/'staging_dir/host/bin/sstrip','-z',server)
        assert library.is_relative_to(export) and server.is_file()
        objects={'usr/libexec/elysium-ssh/dropbear': (server,0o755), 'usr/libexec/elysium-ssh/lib/libpam.so.0': (library,0o755)}
        for name, file in [('Dropbear-LICENSE',db/'LICENSE'),('LibTomCrypt-LICENSE',db/'libtomcrypt/LICENSE'),('LibTomMath-LICENSE',db/'libtommath/LICENSE'),('Linux-PAM-COPYING',linux_pam/'COPYING'),('Linux-PAM-Copyright',linux_pam/'Copyright')]:
            objects['usr/share/elysium/ssh/licenses/'+name] = file,0o644
        if not args.server_only:
            compiler, = sdk.glob('staging_dir/toolchain-x86_64_*/bin/x86_64-openwrt-linux-musl-gcc')
            module=work/'pam_elysium.so'
            run(compiler, '-Os', '-Wall', '-Wextra', '-Werror', '-fPIC', '-shared', '-fstack-protector-strong',
                '-Wl,-z,relro,-z,now,-z,defs', '-Wl,-rpath,$ORIGIN', '-I'+str(target/'usr/include'), '-L'+str(target/'usr/lib'),
                HERE/'pam_elysium.c', '-lpam', '-ljson-c', '-lmbedcrypto', '-o', module,
                env={**os.environ,'STAGING_DIR':str(target)})
            run(sdk/'staging_dir/host/bin/sstrip','-z',module)
            objects['usr/libexec/elysium-ssh/lib/pam_elysium.so'] = module,0o755
        for _,(obj,mode) in objects.items():
            if mode==0o755:
                run('readelf','-d',obj)
        tags=subprocess.check_output(['readelf','-d',server], text=True)
        assert '[libpam.so.0]' in tags and '[$ORIGIN/lib]' in tags
        assert b'elysium-ssh\0' in server.read_bytes()
        pack(objects, out/('server-only.tar.gz' if args.server_only else 'elysium-ssh-runtime-x86_64.tar.gz'))
        record={'upstream':SOURCES,'dropbearRecipeSha256':digest(makefile),'dropbearPatches':{p.name:digest(p) for p in sorted((dropbear_recipe/'patches').glob('*.patch'))},
                'pamRecipeSha256':digest(pam_recipe/'Makefile'),'runtimeFiles':{name:digest(source) for name,(source,_) in sorted(objects.items())}}
        if not args.server_only:
            record['pamModuleSourceSha256']=digest(HERE/'pam_elysium.c')
        (out/'runtime.json').write_text(json.dumps(record, indent=2)+'\n')
        print('Built', len(objects), 'files',flush=True)

if __name__=='__main__': main()
