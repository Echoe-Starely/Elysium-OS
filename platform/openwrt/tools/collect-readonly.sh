#!/bin/sh

# Elysium OS M0 device baseline collector.
# This script writes only to stdout. It does not change UCI, services, interfaces,
# packages, mounts, firewall rules, or files on the OpenWrt device.

set -u

section() {
  printf '\n===== %s =====\n' "$1"
}

read_file() {
  label="$1"
  path="$2"
  section "$label"
  if [ -r "$path" ]; then
    cat "$path"
  else
    printf 'unavailable: %s\n' "$path"
  fi
}

section "collector"
printf 'mode=read-only\n'
printf 'schema=elysium-device-baseline-v2\n'

section "system board"
if command -v ubus >/dev/null 2>&1; then
  ubus call system board 2>&1 || printf 'ubus system board failed\n'
else
  printf 'unavailable: ubus\n'
fi

section "system runtime"
if command -v ubus >/dev/null 2>&1; then
  ubus call system info 2>&1 || printf 'ubus system info failed\n'
else
  printf 'unavailable: ubus\n'
fi

section "kernel"
uname -a 2>&1 || printf 'uname failed\n'

read_file "OpenWrt release" "/etc/openwrt_release"
read_file "OS release" "/etc/os-release"
read_file "CPU" "/proc/cpuinfo"
read_file "memory" "/proc/meminfo"
read_file "load average" "/proc/loadavg"
read_file "uptime" "/proc/uptime"
read_file "kernel modules" "/proc/modules"

section "filesystems"
df -P 2>&1 || printf 'df failed\n'

read_file "mounts" "/proc/mounts"

section "network interfaces without addresses"
for device_path in /sys/class/net/*; do
  [ -e "$device_path" ] || continue
  device_name="${device_path##*/}"
  printf 'interface=%s' "$device_name"
  if [ -r "$device_path/operstate" ]; then
    printf ' state=%s' "$(cat "$device_path/operstate" 2>/dev/null)"
  fi
  if [ -r "$device_path/carrier" ]; then
    printf ' carrier=%s' "$(cat "$device_path/carrier" 2>/dev/null)"
  fi
  if [ -r "$device_path/speed" ]; then
    speed="$(cat "$device_path/speed" 2>/dev/null)"
    [ -n "$speed" ] && printf ' speed_mbps=%s' "$speed"
  fi
  if [ -d "$device_path/wireless" ]; then
    printf ' wireless=yes'
  else
    printf ' wireless=no'
  fi
  if [ -L "$device_path/device" ]; then
    resolved_device_path="$(readlink -f "$device_path/device" 2>/dev/null)"
    if [ -n "$resolved_device_path" ]; then
      printf ' device_path=%s' "$resolved_device_path"
      device_address="${resolved_device_path##*/}"
      case "$device_address" in
        ????\:??\:??.?) printf ' pci_address=%s' "$device_address" ;;
      esac
    fi
    for property in vendor device; do
      if [ -r "$device_path/device/$property" ]; then
        printf ' %s_id=%s' "$property" "$(cat "$device_path/device/$property" 2>/dev/null)"
      fi
    done
  fi
  if [ -L "$device_path/device/driver" ]; then
    driver="$(readlink "$device_path/device/driver" 2>/dev/null)"
    printf ' driver=%s' "${driver##*/}"
  fi
  printf '\n'
done

section "PCI devices"
if command -v lspci >/dev/null 2>&1; then
  lspci -nnk 2>&1 || lspci -nn 2>&1 || lspci 2>&1
else
  for pci_path in /sys/bus/pci/devices/*; do
    [ -e "$pci_path" ] || continue
    pci_name="${pci_path##*/}"
    printf 'pci=%s' "$pci_name"
    for property in class vendor device subsystem_vendor subsystem_device; do
      if [ -r "$pci_path/$property" ]; then
        printf ' %s=%s' "$property" "$(cat "$pci_path/$property" 2>/dev/null)"
      fi
    done
    if [ -L "$pci_path/driver" ]; then
      driver="$(readlink "$pci_path/driver" 2>/dev/null)"
      printf ' driver=%s' "${driver##*/}"
    fi
    printf '\n'
  done
fi

section "installed packages"
if command -v apk >/dev/null 2>&1; then
  apk info -vv 2>&1 || printf 'apk package listing failed\n'
elif command -v opkg >/dev/null 2>&1; then
  opkg list-installed 2>&1 || printf 'opkg package listing failed\n'
else
  printf 'unavailable: apk and opkg\n'
fi

section "collector complete"
printf 'No configuration or service state was changed.\n'
