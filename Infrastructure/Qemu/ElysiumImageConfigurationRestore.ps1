# Prepare a configuration-only restore on the inactive signed system slot.
function Test-ImageConfigurationRestore([string]$PreviousBoot) {
    $facts.configurationRestore=[ordered]@{status='RUNNING';phase='capture-and-change'}
    $proof=$facts.configurationRestore
    function Restore-Progress([string]$Phase){
        $proof.phase=$Phase
        @{phase=$Phase;updatedAt=(Get-Date -Format o)}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $case 'restore-progress.json') -Encoding utf8NoBOM
    }
    $proof.point=Guest '/usr/sbin/elysiumd --system-config-backup-create'|ConvertFrom-Json
    $point=$proof.point.id
    if($point -cnotmatch '^[0-9]{20}$'){throw 'Invalid restore fixture point ID.'}
    $backupPath='/mnt/elysium-data/configuration-backups/'+$point+'.json'
    $proof.backupBytes=Guest "sha256sum '$backupPath'"
    $proof.backedUpHostname=Guest 'uci -q get system.@system[0].hostname'
    $proof.backedUpSettings=Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system /etc/config/mwan3 /etc/config/ddns'
    $null=Guest "set -eu; uci set ddns.global.elysium_restore_fixture='current-fixture-value'; uci commit ddns; uci set system.@system[0].hostname='elysium-restore-current'; uci commit system; sync"
    $proof.liveSettings=Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system /etc/config/mwan3 /etc/config/ddns'
    if($proof.liveSettings -ceq $proof.backedUpSettings){throw 'The restore fixture setting did not change.'}
    Restore-Progress 'transfer-signed-bundle'
    $manifestPath=(Resolve-Path -LiteralPath $RestoreUpdateManifest).ProviderPath
    $signed=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
    $bundle=(Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $manifestPath) $signed.bundle.filename)).ProviderPath
    if($signed.status -cne 'BUILT' -or !$signed.development -or (Digest $bundle) -cne $signed.bundle.sha256){throw 'Restore fixture signed bundle differs.'}
    $proof.manifestSha256=$signed.manifestSha256
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $accessCommand='sha256sum /etc/elysium/auth/admin.json /etc/elysium/access-policy.json /etc/config/dropbear'
    $proof.backedUpAccess=Guest $accessCommand
    $loginBody='{"username":"Elysium","password":"abc123"}'
    function Login-RestoreFixture {
        $login=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -WebSession $session -ContentType 'application/json' -Body $loginBody -Headers @{Origin="http://127.0.0.1:$httpPort"} -SkipHttpErrorCheck -TimeoutSec 10
        if($login.StatusCode -ne 200){throw 'Restore fixture login failed.'}
        $login.Content|ConvertFrom-Json
    }
    $identity=Login-RestoreFixture
    $accessUpdate=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/credentials" -Method POST -WebSession $session -ContentType 'application/json' -Body '{"currentPassword":"abc123","username":"RestoreFixture","newPassword":"restore-fixture"}' -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$identity.csrfToken} -SkipHttpErrorCheck -TimeoutSec 10
    $proof.credentialChangeStatus=$accessUpdate.StatusCode
    $proof.currentAccess=Guest $accessCommand
    if($proof.credentialChangeStatus -ne 200 -or $proof.currentAccess -ceq $proof.backedUpAccess){throw 'Current administrator credentials did not change after the backup.'}
    $loginBody='{"username":"RestoreFixture","password":"restore-fixture"}'
    $identity=Login-RestoreFixture
    $uploaded=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/upload" -Method POST -ContentType application/octet-stream -InFile $bundle -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$identity.csrfToken} -SkipHttpErrorCheck -TimeoutSec 360
    if($uploaded.StatusCode -ne 201 -or ($uploaded.Content|ConvertFrom-Json).manifestSha256 -cne $proof.manifestSha256){throw 'Restore fixture signed upload failed.'}
    $guestBundle='/mnt/elysium-data/system-update/candidate.elyupd'
    $proof.stagedBundle=Guest "sha256sum '$guestBundle'"
    if(!$proof.stagedBundle.StartsWith($signed.bundle.sha256+' ')){throw 'Signed update bytes changed during upload.'}
    function Prepare-RestoreFixture {
        $result=Guest "/usr/sbin/elysiumd --system-config-restore-prepare '$point' '$guestBundle'"|ConvertFrom-Json
        if($result.phase -cne 'prepared' -or $result.configurationRestore.recoveryPointId -cne $point -or $result.configurationRestore.recoveryPointSha256 -cne $proof.point.configurationSha256 -or $result.manifestSha256 -cne $proof.manifestSha256 -or $result.activeSlot -cne 'A' -or $result.candidateSlot -cne 'B' -or !$result.wanRequired){throw 'Restore preparation receipt differs.'}
        $result
    }
    function Get-RestoreStatus {
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/status" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200){throw 'Restore fixture update status failed.'}
        $response.Content|ConvertFrom-Json
    }
    function Assert-RestoreSettings([string]$Expected) {
        if((Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system /etc/config/mwan3 /etc/config/ddns') -cne $Expected){throw 'Active settings differ from the expected recovery state.'}
        if((Guest $accessCommand) -cne $proof.currentAccess){throw 'Restore modified current login or SSH policy.'}
    }
    Restore-Progress 'unhealthy-trial'
    $proof.prepared=Prepare-RestoreFixture
    Assert-RestoreSettings $proof.liveSettings
    $proof.refusals=Guest @'
set -eu
if /usr/sbin/elysiumd --system-update-arm >/tmp/elysium-restore-refusal.log 2>&1; then exit 1; fi
grep -q 'does not match the selected recovery point' /tmp/elysium-restore-refusal.log
if /usr/sbin/elysiumd --system-config-restore-arm 00000000000000000002 >/tmp/elysium-restore-refusal.log 2>&1; then exit 1; fi
grep -q 'does not match the selected recovery point' /tmp/elysium-restore-refusal.log
echo UPDATE_AND_WRONG_POINT_REFUSED
'@
    $proof.armed=Guest "/usr/sbin/elysiumd --system-config-restore-arm '$point'"|ConvertFrom-Json
    if($proof.armed.phase -cne 'armed'){throw 'Selected restore was not armed.'}
    ManagementLink $false 'wan-adapter'
    try{
        $null=& ssh @sshArgs 'sync && reboot' 2>$null
        ManagementLink $false
        try{$null=WiredHealth $true}finally{ManagementLink $true}
        $proof.unhealthyBoot=Boot $PreviousBoot
        $null=Login-RestoreFixture
        $proof.unhealthyStatus=Get-RestoreStatus
        if($proof.unhealthyStatus.current.slot -cne 'B' -or $proof.unhealthyStatus.phase -cne 'trial'){throw 'Expected a non-confirmed restore candidate during WAN loss.'}
        Assert-RestoreSettings $proof.backedUpSettings
        $proof.fallbackBoot=Boot $proof.unhealthyBoot
        $null=Login-RestoreFixture
        $proof.fallbackStatus=Get-RestoreStatus
        if($proof.fallbackStatus.current.slot -cne 'A'){throw 'Unhealthy restore did not return to the previous slot.'}
        Assert-RestoreSettings $proof.liveSettings
    }finally{ManagementLink $true 'wan-adapter'}
    $proof.gatewayAfterFallback=Test-ImageGateway 'after-configuration-restore-fallback'
    $proof.cancel=Guest '/usr/sbin/elysiumd --system-update-cancel'|ConvertFrom-Json
    if($proof.cancel.status -cne 'CANCELLED'){throw 'Old restore schedule could not be cleared.'}
    Restore-Progress 'same-point-retry'
    $proof.preparedRetry=Prepare-RestoreFixture
    $null=Guest "/usr/sbin/elysiumd --system-config-restore-arm '$point'"
    $null=& ssh @sshArgs 'sync && reboot' 2>$null
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    $proof.healthyBoot=Boot $proof.fallbackBoot
    $null=Login-RestoreFixture
    $end=(Get-Date).AddSeconds(65)
    do{
        $proof.confirmed=Get-RestoreStatus
        if($proof.confirmed.phase -ceq 'confirmed'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($proof.confirmed.phase -cne 'confirmed' -or $proof.confirmed.current.slot -cne 'B' -or $proof.confirmed.current.releaseCounter -cne [string]$signed.manifest.releaseCounter){throw 'Healthy restore did not confirm the signed candidate.'}
    Assert-RestoreSettings $proof.backedUpSettings
    $proof.gatewayAfterRestore=Test-ImageGateway 'after-configuration-restore'
    $null=& ssh @sshArgs 'sync && reboot' 2>$null
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    $proof.finalBoot=Boot $proof.healthyBoot
    $null=Login-RestoreFixture
    $proof.afterReboot=Get-RestoreStatus
    if($proof.afterReboot.current.slot -cne 'B' -or $proof.afterReboot.phase -cne 'confirmed'){throw 'Confirmed restored system did not survive reboot.'}
    Assert-RestoreSettings $proof.backedUpSettings
    $proof.activeHostname=(Guest 'ubus call system board'|ConvertFrom-Json).hostname
    if($proof.activeHostname -cne $proof.backedUpHostname){throw 'Restored hostname did not become active at startup.'}
    $proof.backupBytesAfter=Guest "sha256sum '$backupPath'"
    if($proof.backupBytesAfter -cne $proof.backupBytes){throw 'Configuration restore changed its recovery point.'}
    Restore-Progress 'complete'
    $proof.status='PASS'
}
