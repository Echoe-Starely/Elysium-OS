# The data volume is expected to be mounted by normal boot before observation.
function Test-ImageDataMount {
    $raw=Guest @'
set -eu
test -L /etc/rc.d/S18elysium-data-volume
awk '$5=="/mnt/elysium-data" {print; found=1} END {if(!found) exit 1}' /proc/self/mountinfo
ls -ldn /mnt/elysium-data/system-update | awk '$1=="drwx------" && $3==0 && $4==0 {found=1} END {if(!found) exit 1}'
df -k /mnt/elysium-data
cat /sys/class/block/vda4/dev
'@
    $lines=@($raw -split "\r?\n")
    if($lines.Count -lt 4 -or $lines[0] -notmatch ' /mnt/elysium-data ' -or $lines[0] -notmatch ' - ext4 /dev/vda4 '){throw 'Data volume did not mount automatically from its installed partition.'}
    $fields=$lines[0].Split(' ')
    if($fields[2] -cne $lines[-1]){throw 'Mounted device number differs from the installed Data partition.'}
    $flags=@($fields[5].Split(','))
    foreach($required in @('rw','nosuid','nodev','noexec')){if($required -cnotin $flags){throw "Data mount lacks $required."}}
    $idempotent=Guest '/usr/sbin/elysiumd --system-mount-data'|ConvertFrom-Json
    if($idempotent.status -cne 'MOUNTED' -or !$idempotent.alreadyMounted){throw 'Repeated Data mounting did not observe the same mount.'}
    @{mount=$lines[0];capacity=$lines[-2];device=$lines[-1];idempotent=$true}
}

function Get-ImageDataProof([string]$BundlePath) {
    Guest ("set -eu; test ! -e /tmp/update-status.elyupd; test -f $BundlePath; test -f /mnt/elysium-data/system-update/persistence.marker; sha256sum $BundlePath /mnt/elysium-data/system-update/persistence.marker")
}

function Complete-ImageUpdateData([string]$BundlePath,[string]$PreviousBoot) {
    $proof=$facts.updateData
    $proof.candidate=Test-ImageDataMount
    $proof.filesAfterUpdate=Get-ImageDataProof $BundlePath
    if($proof.filesBefore -cne $proof.filesAfterUpdate -or $proof.source.device -cne $proof.candidate.device){throw 'Data content or identity changed across the system update.'}
    & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
    ManagementLink $false;$proof.wiredAfterReboot=WiredHealth $true;ManagementLink $true
    $proof.bootAfter=Boot $PreviousBoot
    $proof.afterReboot=Test-ImageDataMount
    $proof.filesAfterReboot=Get-ImageDataProof $BundlePath
    if($proof.filesBefore -cne $proof.filesAfterReboot){throw 'Data content changed after normal reboot.'}
    Login-UpdateStatus
    $proof.statusAfterReboot=(Update-Api).Content|ConvertFrom-Json
    if($proof.statusAfterReboot.phase -cne 'confirmed' -or $proof.statusAfterReboot.current.slot -cne 'B'){throw 'Normal reboot did not retain the confirmed system.'}
    $proof.gatewayAfterReboot=Test-ImageGateway 'after-shared-data-reboot'
    $proof.status='PASS'
}
