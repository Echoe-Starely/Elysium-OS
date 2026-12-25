# A/B one-shot trial and fallback gate inside the isolated image test.
function Test-ImageAbTrial([string]$PreviousBoot){
    $proof=[ordered]@{bootAfter=$PreviousBoot}

    $proof.phase='trial-slot-B'
    $proof.slotA=Guest 'set -eu; grep -q "elysium.slot=A" /proc/cmdline; cat /proc/cmdline; cat /etc/elysium/ab-layout.json'
    $proof.slotAConfiguration=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp'
    $armCommand=@'
set -eu
mkdir -p /mnt/elysium-efi
mount /dev/vda1 /mnt/elysium-efi
test -f /mnt/elysium-efi/boot/grub/grubenv
{ printf '# GRUB Environment Block\nactive_slot=A\ntrial_slot=B\n'; head -c 1024 /dev/zero | tr '\000' '#'; } | head -c 1024 >/tmp/elysium-trial-env
test "$(wc -c </tmp/elysium-trial-env)" -eq 1024
dd if=/tmp/elysium-trial-env of=/mnt/elysium-efi/boot/grub/grubenv bs=1024 count=1 conv=notrunc
sync
umount /mnt/elysium-efi
'@
    if($manifest.layout.bootMetadata -ceq 'split-env-v1'){
        $armCommand=$armCommand.Replace("test -f /mnt/elysium-efi/boot/grub/grubenv","test -f /mnt/elysium-efi/boot/grub/active.env").Replace("active_slot=A\ntrial_slot=B\n","trial_slot=B\n").Replace('/boot/grub/grubenv bs=1024','/boot/grub/trial.env bs=1024')
    }
    $proof.armTrial=Guest $armCommand
    & ssh @sshArgs 'sync && reboot -f' 2>$null|Out-Null
    ManagementLink $false
    $proof.wiredTrial=WiredHealth $true
    ManagementLink $true
    $proof.bootTrial=Boot $proof.bootAfter
    $slotCommand=@'
set -eu
grep -q 'elysium.slot=B' /proc/cmdline
test ! -e /etc/elysium/auth/admin.json
mkdir -p /mnt/elysium-efi
mount /dev/vda1 /mnt/elysium-efi
grep -q '^active_slot=A$' /mnt/elysium-efi/boot/grub/grubenv
grep -q '^trial_slot=$' /mnt/elysium-efi/boot/grub/grubenv
umount /mnt/elysium-efi
cat /proc/cmdline
'@
    if($manifest.layout.bootMetadata -ceq 'split-env-v1'){
        $slotCommand=$slotCommand.Replace("'^active_slot=A$' /mnt/elysium-efi/boot/grub/grubenv","'^active_slot=A$' /mnt/elysium-efi/boot/grub/active.env").Replace("'^trial_slot=$' /mnt/elysium-efi/boot/grub/grubenv","'^trial_slot=$' /mnt/elysium-efi/boot/grub/trial.env")
    }
    $proof.slotB=Guest $slotCommand
    $fresh=Http '/api/v1/auth/setup'
    if(!($fresh.Content|ConvertFrom-Json).setupRequired){throw 'Trial B unexpectedly reused slot A credentials.'}
    $proof.phase='unconfirmed-trial-fallback-A'
    & ssh @sshArgs 'sync && reboot -f' 2>$null|Out-Null
    ManagementLink $false
    $proof.wiredFallback=WiredHealth $true
    ManagementLink $true
    $proof.bootFallback=Boot $proof.bootTrial
    $proof.slotFallback=Guest 'set -eu; grep -q "elysium.slot=A" /proc/cmdline; cat /proc/cmdline'
    $proof.fallbackConfiguration=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp'
    if($proof.slotAConfiguration -cne $proof.fallbackConfiguration){throw 'Unconfirmed trial changed slot A settings.'}
    $end=(Get-Date).AddSeconds(15)
    do{try{$post=Http '/api/v1/auth/setup';if($post.StatusCode -eq 200){break}}catch{};Start-Sleep -Milliseconds 250}while((Get-Date) -lt $end)
    if(($post.Content|ConvertFrom-Json).setupRequired){throw 'Fallback A lost its credentials.'}
    $login=Http '/api/v1/auth/login' 'POST' '{"username":"Elysium","password":"abc123"}'
    if($login.StatusCode -ne 200 -or !($login.Content|ConvertFrom-Json).authenticated){throw 'Original credentials did not work after A/B fallback.'}
    $proof.oneShotTrialConsumed=$true
    $proof.unconfirmedFallbackPassed=$true

    $proof
}
