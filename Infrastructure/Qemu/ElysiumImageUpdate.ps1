# Actual signed U3 preparation, interrupted write, unhealthy trial and successful update.
function Test-ImageSystemUpdate([string]$PreviousBoot){
    $facts.update=[ordered]@{phase='prepare-inputs';bootBefore=$PreviousBoot}
    $proof=$facts.update
    function Set-UpdatePhase([string]$Phase){
        $proof.phase=$Phase
        $facts.phase="system-update-$Phase"
        @{phase=$Phase;updatedAt=(Get-Date -Format o)}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $case 'update-progress.json') -Encoding utf8NoBOM
    }
    $bundleManifest=(Resolve-Path -LiteralPath $UpdateManifest).ProviderPath
    $signed=Get-Content -LiteralPath $bundleManifest -Raw|ConvertFrom-Json
    $bundle=(Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $bundleManifest) $signed.bundle.filename)).ProviderPath
    if($signed.status -cne 'BUILT' -or !$signed.development -or (Digest $bundle) -cne $signed.bundle.sha256){throw 'Signed fixture bundle differs from its receipt.'}
    $proof.bundleSha256=Digest $bundle
    $proof.expectedVersion=$signed.manifest.version
    $proof.expectedCounter=$signed.manifest.releaseCounter
    $prefixInput=[IO.File]::OpenRead($bundle)
    try{
        $header=[byte[]]::new(12)
        if($prefixInput.Read($header,0,12) -ne 12){throw 'Bundle header was truncated.'}
        $rootOffset=76L+[BitConverter]::ToUInt32($header,8)+[long]$signed.manifest.kernel.bytes
        $null=$prefixInput.Seek($rootOffset,[IO.SeekOrigin]::Begin)
        $rootPrefix=[byte[]]::new(65536)
        if($prefixInput.Read($rootPrefix,0,$rootPrefix.Length) -ne $rootPrefix.Length){throw 'Bundle root prefix was truncated.'}
        $expectedPrefix=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($rootPrefix)).ToLowerInvariant()
        $proof.expectedRawRootPrefixSha256=$expectedPrefix
    }finally{$prefixInput.Dispose()}
    $compressed=Join-Path $case 'update.elyupd.gz'
    $src=[IO.File]::OpenRead($bundle)
    $dst=[IO.File]::Create($compressed)
    try{
        $gzip=[IO.Compression.GZipStream]::new($dst,[IO.Compression.CompressionLevel]::Fastest,$true)
        try{$src.CopyTo($gzip)}finally{$gzip.Dispose()}
    }finally{$src.Dispose();$dst.Dispose()}
    function Send-Bundle{
        $start=[Diagnostics.ProcessStartInfo]::new('ssh')
        $start.UseShellExecute=$false;$start.CreateNoWindow=$true
        $start.RedirectStandardInput=$true;$start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
        foreach($arg in $sshArgs){$start.ArgumentList.Add([string]$arg)}
        $start.ArgumentList.Add('cat >/tmp/update.elyupd.gz')
        $send=[Diagnostics.Process]::Start($start)
        $bundleStream=[IO.File]::OpenRead($compressed)
        try{$bundleStream.CopyTo($send.StandardInput.BaseStream);$send.StandardInput.Close();if(!$send.WaitForExit(120000)){$send.Kill();throw 'Bundle transport timed out.'}
            if($send.ExitCode){throw ('Bundle transport failed: '+$send.StandardError.ReadToEnd())}
        }finally{$bundleStream.Dispose();$send.Dispose()}
        $check=Guest 'set -eu; gzip -dc /tmp/update.elyupd.gz >/tmp/update.elyupd; rm /tmp/update.elyupd.gz; sha256sum /tmp/update.elyupd'
        if($check -notmatch "^$($signed.bundle.sha256) "){throw 'Transported bundle checksum differs.'}
    }
    function Reset-ImageMachine{
        $tcp=[Net.Sockets.TcpClient]::new('127.0.0.1',$qmpPort)
        try{
            $stream=$tcp.GetStream();$stream.ReadTimeout=5000;$reader=[IO.StreamReader]::new($stream);$writer=[IO.StreamWriter]::new($stream);$writer.AutoFlush=$true
            $null=$reader.ReadLine()
            foreach($req in @(@{execute='qmp_capabilities';id='cap'},@{execute='system_reset';id='reset'})){
                $writer.WriteLine(($req|ConvertTo-Json -Compress))
                do{$reply=$reader.ReadLine()|ConvertFrom-Json}while($reply.id -cne $req.id)
                if($reply.error){throw ($reply.error|ConvertTo-Json -Compress)}
            }
        }finally{$tcp.Dispose()}
    }
    function Restart-UpdateImage([string]$OldBoot,[switch]$HardReset){
        if($HardReset){ManagementLink $false;Reset-ImageMachine}else{
            & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
            ManagementLink $false
        }
        $null=WiredHealth $true
        ManagementLink $true
        Boot $OldBoot
    }
    function Login-AfterUpdate{
        $end=(Get-Date).AddSeconds(20)
        do{try{$login=Http '/api/v1/auth/login' 'POST' '{"username":"Elysium","password":"abc123"}';if($login.StatusCode -eq 200 -and ($login.Content|ConvertFrom-Json).authenticated){return}}catch{};Start-Sleep -Milliseconds 250}while((Get-Date) -lt $end)
        throw 'Migrated password did not log in.'
    }
    $proof.configurationBefore=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system /etc/elysium/network-role-state.d/role-plan-*.json'
    Set-UpdatePhase 'interrupted-inactive-write'
    Send-Bundle
    $prepareStart=[Diagnostics.ProcessStartInfo]::new('ssh')
    $prepareStart.UseShellExecute=$false;$prepareStart.CreateNoWindow=$true
    $prepareStart.RedirectStandardOutput=$true;$prepareStart.RedirectStandardError=$true
    foreach($arg in $sshArgs){$prepareStart.ArgumentList.Add([string]$arg)}
    $prepareStart.ArgumentList.Add('-n')
    $prepareStart.ArgumentList.Add(@'
set -eu
echo $$ >/tmp/update-interrupted.pid
exec /usr/sbin/elysiumd --system-update-prepare /tmp/update.elyupd >/tmp/update-interrupted.log 2>&1
'@)
    $prepareProcess=[Diagnostics.Process]::Start($prepareStart)
    try{
    $observe=@'
set -eu
for attempt in $(seq 1 150); do
  if [ ! -e /tmp/update-interrupted.pid ]; then sleep 1; continue; fi
  pid=$(cat /tmp/update-interrupted.pid)
  if ! kill -0 "$pid" 2>/dev/null; then cat /tmp/update-interrupted.log; exit 1; fi
  if [ ! -e /etc/elysium/update/prepared.json ]; then sleep 1; continue; fi
  prefix=$(dd if=/dev/vda3 bs=65536 count=1 2>/dev/null | sha256sum | awk '{print $1}')
  if [ "$prefix" != EXPECTED_ROOT_PREFIX ]; then sleep 1; continue; fi
  kill -STOP "$pid"
  for settled in $(seq 1 5); do
    if grep -q '^State:.*T' /proc/"$pid"/status; then break; fi
    sleep 1
  done
  grep -q '^State:.*T' /proc/"$pid"/status
  grep -q '^Name:.*elysiumd$' /proc/"$pid"/status
  maximum=$(awk '$1=="pos:" && $2>maximum {maximum=$2} END {print maximum+0}' /proc/"$pid"/fdinfo/*)
  length=$(wc -c </tmp/update.elyupd)
  # Source cursor is the largest open descriptor position during root copying.
  # EOF would mean copying already completed, so it cannot count as interruption.
  test "$maximum" -gt 0
  test "$maximum" -lt "$length"
  echo STOPPED
  printf 'rawRootPrefix=%s maximumDescriptorPosition=%s bundleLength=%s\n' "$prefix" "$maximum" "$length"
  grep '^pos:' /proc/"$pid"/fdinfo/*
  cat /etc/elysium/update/prepared.json
  exit 0
done
cat /tmp/update-interrupted.log
echo 'Partial inactive write was not observed.' >&2
exit 1
'@
    $state=Guest ($observe.Replace('EXPECTED_ROOT_PREFIX',$expectedPrefix))
    if($state -notmatch '^STOPPED'){throw 'Did not interrupt an in-progress inactive slot write.'}
    $proof.interruptedWrite=$state
    $proof.bootAfterInterruptedWrite=Restart-UpdateImage $PreviousBoot -HardReset
    }finally{
        if(!$prepareProcess.WaitForExit(5000)){$prepareProcess.Kill();$prepareProcess.WaitForExit()}
        $proof.interruptedProcessExitCode=$prepareProcess.ExitCode
        $proof.interruptedProcessStderr=$prepareProcess.StandardError.ReadToEnd()
        $prepareProcess.Dispose()
    }
    $proof.interruptedFallback=Guest 'set -eu; grep -q elysium.slot=A /proc/cmdline; cat /proc/cmdline'
    Login-AfterUpdate
    $proof.gatewayAfterInterruption=Test-ImageGateway 'after-interrupted-system-write'
    Set-UpdatePhase 'unhealthy-candidate'
    Send-Bundle
    $proof.preparedUnhealthy=Guest '/usr/sbin/elysiumd --system-update-prepare /tmp/update.elyupd'|ConvertFrom-Json
    $proof.injectedHealthFailure=Guest @'
set -eu
mkdir -p /mnt/elysium-test-candidate
mount /dev/vda3 /mnt/elysium-test-candidate
test -L /mnt/elysium-test-candidate/etc/rc.d/S19dnsmasq
rm /mnt/elysium-test-candidate/etc/rc.d/S19dnsmasq
sync
umount /mnt/elysium-test-candidate
echo DNS_SERVICE_DISABLED_FOR_FAILURE_TEST
'@
    $proof.armedUnhealthy=Guest '/usr/sbin/elysiumd --system-update-arm'|ConvertFrom-Json
    $proof.bootUnhealthy=Restart-UpdateImage $proof.bootAfterInterruptedWrite
    $proof.unhealthySlot=Guest 'set -eu; grep -q elysium.slot=B /proc/cmdline; cat /proc/cmdline'
    # Health worker has 60 seconds to restore required services, then normal reboot.
    ManagementLink $false
    $proof.unhealthyFallbackHealth=WiredHealth $true
    ManagementLink $true
    $proof.bootAfterUnhealthy=Boot $proof.bootUnhealthy
    $proof.unhealthyFallback=Guest 'set -eu; grep -q elysium.slot=A /proc/cmdline; cat /proc/cmdline'
    Login-AfterUpdate
    $proof.gatewayAfterUnhealthy=Test-ImageGateway 'after-unhealthy-system-trial'
    Set-UpdatePhase 'healthy-version-update'
    Send-Bundle
    $proof.preparedHealthy=Guest '/usr/sbin/elysiumd --system-update-prepare /tmp/update.elyupd'|ConvertFrom-Json
    $null=Guest 'set -eu; cp /etc/config/system /tmp/update-system-original; uci set system.@system[0].hostname=changed-during-update; uci commit system'
    $refusal=Guest 'if /usr/sbin/elysiumd --system-update-arm >/tmp/update-drift.log 2>&1; then echo UNEXPECTED_ARM; else cat /tmp/update-drift.log; fi'
    if($refusal -notmatch 'configuration changed' -or $refusal -match 'UNEXPECTED_ARM'){throw 'Configuration drift was not refused before trial.'}
    $proof.configurationDriftRefused=$refusal
    $null=Guest 'set -eu; cp /tmp/update-system-original /etc/config/system; sync'
    $proof.armedHealthy=Guest '/usr/sbin/elysiumd --system-update-arm'|ConvertFrom-Json
    $proof.bootHealthy=Restart-UpdateImage $proof.bootAfterUnhealthy
    Login-AfterUpdate
    $end=(Get-Date).AddSeconds(70)
    do{
        $pending=Guest 'cat /etc/elysium/update/pending.json'|ConvertFrom-Json
        if($pending.phase -ceq 'confirmed'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($pending.phase -cne 'confirmed' -or $pending.version -cne $signed.manifest.version -or $pending.releaseCounter -ne $signed.manifest.releaseCounter){throw 'New system did not confirm the signed version.'}
    $proof.confirmed=$pending
    $proof.configurationAfter=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system /etc/elysium/network-role-state.d/role-plan-*.json'
    if($proof.configurationBefore -cne $proof.configurationAfter){throw 'Version update changed migrated core settings.'}
    # The management user backend has its own DHCP server; isolate it while renewing.
    ManagementLink $false
    try{
    $null=Client 'ubus call network.interface.wan down; ubus call network.interface.wan up'
    $end=(Get-Date).AddSeconds(20)
    do{
        $dhcp=Client 'ubus call network.interface.wan status'|ConvertFrom-Json
        if($dhcp.up -and $dhcp.data.dhcpserver -ceq '10.0.11.11'){break}
        Start-Sleep -Milliseconds 250
    }while((Get-Date) -lt $end)
    $proof.clientDhcpAfterUpdate=$dhcp
    if(!$dhcp.up -or $dhcp.data.dhcpserver -cne '10.0.11.11'){throw 'Updated system did not renew the wired DHCP client lease.'}
    }finally{ManagementLink $true}
    $proof.gatewayAfterUpdate=Test-ImageGateway 'after-confirmed-system-update'
    $proof.bootAfterConfirmedRestart=Restart-UpdateImage $proof.bootHealthy
    $proof.confirmedRestart=Guest 'set -eu; grep -q elysium.slot=B /proc/cmdline; cat /etc/elysium/image.json; cat /etc/elysium/update/pending.json'
    Login-AfterUpdate
    $proof.gatewayAfterConfirmedRestart=Test-ImageGateway 'after-confirmed-update-restart'
    Set-UpdatePhase 'corrupt-trial-metadata-after-confirmed-B'
    $proof.trialCorruption=Guest @'
set -eu
mkdir -p /mnt/elysium-test-efi
mount /dev/vda1 /mnt/elysium-test-efi
grep -q '^active_slot=B$' /mnt/elysium-test-efi/boot/grub/active.env
sha256sum /mnt/elysium-test-efi/boot/grub/active.env
dd if=/dev/zero of=/mnt/elysium-test-efi/boot/grub/trial.env bs=512 count=1 conv=notrunc
sha256sum /mnt/elysium-test-efi/boot/grub/trial.env
sync
umount /mnt/elysium-test-efi
'@
    $proof.bootAfterTrialCorruption=Restart-UpdateImage $proof.bootAfterConfirmedRestart -HardReset
    $proof.corruptTrialKeptConfirmedB=Guest 'set -eu; grep -q elysium.slot=B /proc/cmdline; cat /proc/cmdline'
    Login-AfterUpdate
    $proof.gatewayAfterTrialCorruption=Test-ImageGateway 'after-corrupt-trial-metadata'
    $proof.trialMetadataFixtureRestored=Guest @'
set -eu
mount /dev/vda1 /mnt/elysium-test-efi
grep -q '^active_slot=B$' /mnt/elysium-test-efi/boot/grub/active.env
{ printf '# GRUB Environment Block\ntrial_slot=\n'; head -c 1024 /dev/zero | tr '\000' '#'; } | head -c 1024 >/tmp/update-restore-trial.env
dd if=/tmp/update-restore-trial.env of=/mnt/elysium-test-efi/boot/grub/trial.env bs=1024 count=1 conv=notrunc
sha256sum /mnt/elysium-test-efi/boot/grub/active.env
sync
umount /mnt/elysium-test-efi
'@
    Send-Bundle
    $proof.sameVersionRefusal=Guest 'if /usr/sbin/elysiumd --system-update-prepare /tmp/update.elyupd >/tmp/update-same.log 2>&1; then echo UNEXPECTED_INSTALL; else cat /tmp/update-same.log; fi'
    if($proof.sameVersionRefusal -notmatch 'non-increasing' -or $proof.sameVersionRefusal -match 'UNEXPECTED_INSTALL'){throw 'Installed version counter did not refuse replay.'}
    $proof.bundleAfter=Digest $bundle
    if($proof.bundleAfter -cne $proof.bundleSha256){throw 'Source signed bundle changed.'}
    Remove-Item -LiteralPath $compressed
    Set-UpdatePhase 'complete'
    $proof.status='PASS'
}
