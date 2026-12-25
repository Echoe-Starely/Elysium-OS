# Verify private payload bytes in the guest and return only metadata to the host.
function Test-ImageConfigurationBackup {
    $facts.configurationBackup=[ordered]@{status='RUNNING';phase='create';scope='private-local-recovery-points-on-installed-data'}
    $proof=$facts.configurationBackup
    $proof.initial=Guest '/usr/sbin/elysiumd --system-config-backup-list'
    if($proof.initial -cne '[]'){throw 'A fresh image already contains a configuration backup.'}
    $proof.first=Guest '/usr/sbin/elysiumd --system-config-backup-create'|ConvertFrom-Json
    if($proof.first.id -cne '00000000000000000001' -or $proof.first.fileCount -lt 9 -or $proof.first.configurationSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid first configuration backup receipt.'}
    $repeat=Guest '/usr/sbin/elysiumd --system-config-backup-create'|ConvertFrom-Json
    if(($repeat|ConvertTo-Json -Compress) -cne ($proof.first|ConvertTo-Json -Compress)){throw 'Unchanged configuration created a duplicate recovery point.'}
    $proof.unchangedDeduplicated=$true
    $proof.firstStorage=Guest @'
set -eu
dir=/mnt/elysium-data/configuration-backups
backup="$dir/00000000000000000001.json"
ls -ldn "$dir"
ls -ln "$backup"
test ! -e "$dir/.pending"
actual=$(ucode -e 'let payload = json(require("fs").readfile(ARGV[0])); let bytes = b64dec(payload.files["etc/config/network"]); if (!bytes) exit(1); print(bytes);' "$backup" | sha256sum | cut -d ' ' -f 1)
expected=$(sha256sum /etc/config/network | cut -d ' ' -f 1)
test "$actual" = "$expected"
echo NETWORK_PAYLOAD_MATCHED
'@
    if($proof.firstStorage -notmatch '(?m)^drwx------\s+\d+\s+0\s+0\s' -or $proof.firstStorage -notmatch '(?m)^-rw-------\s+1\s+0\s+0\s' -or $proof.firstStorage -notmatch 'NETWORK_PAYLOAD_MATCHED'){throw 'Backup protection or captured payload differs.'}
    $proof.phase='interrupted-write-and-new-version'
    $proof.pendingRefusal=Guest @'
set -eu
trap 'uci revert ddns.global.elysium_backup_fixture' EXIT
uci set ddns.global.elysium_backup_fixture='pending-fixture-value'
if /usr/sbin/elysiumd --system-config-backup-create >/tmp/elysium-backup-refusal.log 2>&1; then exit 1; fi
test "$(uci get ddns.global.elysium_backup_fixture)" = pending-fixture-value
test ! -e /mnt/elysium-data/configuration-backups/00000000000000000002.json
echo PENDING_CONFIGURATION_REFUSED
'@
    $null=Guest @'
set -eu
umask 077
printf 'interrupted fixture' > /mnt/elysium-data/configuration-backups/.pending
uci set ddns.global.elysium_backup_fixture='committed-fixture-value'
uci commit ddns
'@
    $proof.second=Guest '/usr/sbin/elysiumd --system-config-backup-create'|ConvertFrom-Json
    if($proof.second.id -cne '00000000000000000002' -or $proof.second.configurationSha256 -ceq $proof.first.configurationSha256){throw 'Committed configuration change did not create a distinct recovery point.'}
    $proof.corruptionRefusal=Guest @'
set -eu
dir=/mnt/elysium-data/configuration-backups
backup="$dir/00000000000000000002.json"
test ! -e "$dir/.pending"
test ! -e /tmp/elysium-recovery-fixture-original.json
mv "$backup" /tmp/elysium-recovery-fixture-original.json
trap 'rm -f "$backup"; mv /tmp/elysium-recovery-fixture-original.json "$backup"' EXIT
umask 077
sed 's/"configurationSha256":"./"configurationSha256":"Z/' /tmp/elysium-recovery-fixture-original.json > "$backup"
if /usr/sbin/elysiumd --system-config-backup-list >/tmp/elysium-backup-integrity.log 2>&1; then exit 1; fi
grep -q 'recovery point digest differs' /tmp/elysium-backup-integrity.log
echo CORRUPT_BACKUP_REFUSED
'@
    $proof.linkRefusal=Guest @'
set -eu
dir=/mnt/elysium-data/configuration-backups
target="$dir/00000000000000000002.json"
ln -s 00000000000000000002.json "$dir/.pending"
trap 'rm -f "$dir/.pending"' EXIT
before=$(sha256sum "$target")
if /usr/sbin/elysiumd --system-config-backup-create >/tmp/elysium-backup-link.log 2>&1; then exit 1; fi
test -L "$dir/.pending"
test "$(sha256sum "$target")" = "$before"
grep -q 'invalid interrupted configuration backup' /tmp/elysium-backup-link.log
echo LINKED_STAGING_REFUSED
'@
    $proof.beforeReboot=Guest '/usr/sbin/elysiumd --system-config-backup-list'
    $points=@($proof.beforeReboot|ConvertFrom-Json)
    if($points.Count -ne 2 -or $proof.beforeReboot -match 'committed-fixture-value|etc/config/|"files"'){throw 'Recovery list returned incorrect metadata.'}
    $proof.bytesBeforeReboot=Guest 'sha256sum /mnt/elysium-data/configuration-backups/[0-9]*.json'
    $proof.phase='persistence'
    $proof.bootBefore=Guest 'cat /proc/sys/kernel/random/boot_id'
    $null=& ssh @sshArgs 'sync && reboot' 2>$null
    ManagementLink $false
    try{$proof.wiredAfterRestart=WiredHealth $true}finally{ManagementLink $true}
    $proof.bootAfter=Boot $proof.bootBefore
    $proof.afterReboot=Guest '/usr/sbin/elysiumd --system-config-backup-list'
    $proof.bytesAfterReboot=Guest 'sha256sum /mnt/elysium-data/configuration-backups/[0-9]*.json'
    if($proof.afterReboot -cne $proof.beforeReboot -or $proof.bytesAfterReboot -cne $proof.bytesBeforeReboot){throw 'Configuration recovery points changed across reboot.'}
    $proof.gateway=Test-ImageGateway 'after-configuration-backup-reboot'
    $proof.phase='complete';$proof.status='PASS'
}
