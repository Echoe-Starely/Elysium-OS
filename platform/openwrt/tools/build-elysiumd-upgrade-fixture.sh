#!/usr/bin/env bash

set -euo pipefail

# SDK helpers must not fall through to Windows command wrappers via WSL PATH.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

archive_path="$1"
package_path="$2"
project_root="$3"
output_directory="$4"
package_release="$5"

sdk_name="openwrt-sdk-25.12.5-x86-64_gcc-14.3.0_musl.Linux-x86_64"
cache_root="/root/.cache/elysium-openwrt-sdk-25.12.5"
sdk_root="$cache_root/$sdk_name"

if [[ ! -f "$archive_path" ]]; then
  echo "Fixed SDK archive not found: $archive_path" >&2
  exit 2
fi

if [[ ! -x "$sdk_root/scripts/feeds" ]]; then
  rm -rf -- "$cache_root"
  mkdir -p -- "$cache_root"
  tar --zstd -xf "$archive_path" -C "$cache_root"
fi

cd "$sdk_root"
for feed in base packages; do
  if [[ ! -d "feeds/$feed" ]]; then
    ./scripts/feeds update "$feed"
  fi
done
./scripts/feeds install procd
./scripts/feeds install mwan3
./scripts/feeds install tune2fs
./scripts/feeds install resize2fs
./scripts/feeds install uclient-fetch
./scripts/feeds install ca-bundle
./scripts/feeds install libustream-mbedtls

rm -rf -- package/elysiumd
cp -a -- "$package_path" package/elysiumd

if [[ ! -f .config ]] ||
   ! grep -qx '# CONFIG_ALL_KMODS is not set' .config ||
   ! grep -qx '# CONFIG_ALL_NONSHARED is not set' .config ||
   ! grep -qx 'CONFIG_PACKAGE_elysiumd=m' .config ||
   grep -qE '^CONFIG_ALL_(KMODS|NONSHARED)=' .config; then
  touch .config
  sed -i -e '/^CONFIG_ALL_KMODS=/d' -e '/^CONFIG_ALL_NONSHARED=/d' -e '/^CONFIG_PACKAGE_elysiumd=/d' .config
  printf '%s\n' '# CONFIG_ALL_KMODS is not set' '# CONFIG_ALL_NONSHARED is not set' 'CONFIG_PACKAGE_elysiumd=m' >> .config
fi
make defconfig
make package/elysiumd/clean ELYSIUM_OS_ROOT="$project_root"
make package/elysiumd/compile ELYSIUM_OS_ROOT="$project_root"

artifact_name="elysiumd-0.1.0-r${package_release}.apk"
artifact_path="$(find bin/packages -type f -name "$artifact_name" -print -quit)"
if [[ -z "$artifact_path" ]]; then
  echo "Built upgrade fixture not found: $artifact_name" >&2
  exit 3
fi

mkdir -p -- "$output_directory"
cp -f -- "$artifact_path" "$output_directory/$artifact_name"
staging_dir/host/bin/apk verify --allow-untrusted "$output_directory/$artifact_name"
staging_dir/host/bin/apk adbdump "$output_directory/$artifact_name" > "$output_directory/$artifact_name.adb"

printf '%s\n' "$output_directory/$artifact_name"
