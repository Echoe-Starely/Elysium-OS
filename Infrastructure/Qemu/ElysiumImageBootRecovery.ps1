function Test-ImageBootRecovery {
    $facts.bootRecovery=[ordered]@{status='RUNNING';observations=@()}
    $proof=$facts.bootRecovery
    $uri="http://127.0.0.1:$httpPort/api/v1/system/boot"
    function Recovery-Login {
        $script:recoverySession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -WebSession $script:recoverySession -Headers @{Origin="http://127.0.0.1:$httpPort"} -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200){throw 'Recovery login failed.'}
        $script:recoveryCsrf=($response.Content|ConvertFrom-Json).csrfToken
    }
    function Boot-Request([string]$Method='GET',[string]$Body='',[switch]$Anonymous,[switch]$NoCsrf,[string]$Origin="http://127.0.0.1:$httpPort") {
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$session.Cookies=$script:recoverySession.Cookies}
        $headers=@{Origin=$Origin}
        $parameters=@{Uri=$uri;Method=$Method;WebSession=$session;Headers=$headers;SkipHttpErrorCheck=$true;TimeoutSec=10}
        if($Method -eq 'PUT'){
            $parameters.ContentType='application/json';$parameters.Body=$Body
            if(!$NoCsrf -and !$Anonymous){$headers['X-Elysium-CSRF']=$script:recoveryCsrf}
        }
        Invoke-WebRequest @parameters
    }
    function Observe-Boot([string]$Current,[string]$Next,[bool]$Restart,[bool]$Issue=$false){
        $response=Boot-Request
        if($response.StatusCode -ne 200 -or $response.Content -match '/mnt/|/etc/|/tmp/|bootId'){throw 'Boot observation is unavailable or exposes private state.'}
        $value=$response.Content|ConvertFrom-Json
        if($value.schemaVersion -ne 1 -or $value.currentMode -cne $Current -or $value.nextMode -cne $Next -or $value.restartRequired -cne $Restart -or $value.optionalContainersSuppressed -cne ($Current -ceq 'safe') -or [bool]$value.issue -cne $Issue){throw ('Unexpected boot observation: '+$response.Content)}
        $proof.observations+=,$value
        $value
    }
    function Set-Boot([string]$Mode){
        $response=Boot-Request PUT (@{mode=$Mode}|ConvertTo-Json -Compress)
        if($response.StatusCode -ne 200){throw ('Boot selection failed: '+$response.Content)}
        $proof.observations+=,($response.Content|ConvertFrom-Json)
    }
    function Recovery-Restart {
        $before=Guest 'cat /proc/sys/kernel/random/boot_id'
        $null=& ssh @sshArgs 'sync && reboot' 2>$null
        ManagementLink $false
        try{$null=WiredHealth $true}finally{ManagementLink $true}
        $after=Boot $before
        Recovery-Login
        if($before -ceq $after){throw 'Recovery did not restart the guest.'}
        $proof.lastBoot=$after
    }
    function Wait-RecoveryEngine {
        $end=(Get-Date).AddSeconds(60)
        do{
            $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/containers/status" -WebSession $script:recoverySession -SkipHttpErrorCheck -TimeoutSec 8
            if($response.StatusCode -eq 200 -and ($response.Content|ConvertFrom-Json).state -ceq 'running'){return $response.Content|ConvertFrom-Json}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Container runtime did not return after leaving safe mode.'
    }
    Recovery-Login
    $proof.installedPrograms=Guest 'sha256sum /usr/sbin/elysiumd /usr/sbin/elysium-networkd; readlink /etc/rc.d/S19elysium-boot-mode; cat /usr/share/elysium/boot-mode-v1'
    $proof.normal=Observe-Boot normal normal $false
    $proof.refusals=[ordered]@{
        anonymous=(Boot-Request -Anonymous).StatusCode
        writeAnonymous=(Boot-Request PUT '{"mode":"safe"}' -Anonymous).StatusCode
        missingCsrf=(Boot-Request PUT '{"mode":"safe"}' -NoCsrf).StatusCode
        foreignOrigin=(Boot-Request PUT '{"mode":"safe"}' -Origin 'http://foreign.invalid').StatusCode
        invalid=(Boot-Request PUT '{"mode":"other"}').StatusCode
        extraField=(Boot-Request PUT '{"mode":"safe","path":"/tmp/invalid"}').StatusCode
        duplicate=(Boot-Request PUT '{"mode":"safe","mode":"normal"}').StatusCode
    }
    if($proof.refusals.anonymous -ne 401 -or $proof.refusals.writeAnonymous -ne 401 -or $proof.refusals.missingCsrf -ne 403 -or $proof.refusals.foreignOrigin -ne 403 -or $proof.refusals.invalid -ne 400 -or $proof.refusals.extraField -ne 400 -or $proof.refusals.duplicate -ne 400){throw 'Boot control did not enforce authentication and exact input.'}
    $enabled=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/containers/engine" -Method PUT -ContentType application/json -Body '{"enabled":true}' -WebSession $script:recoverySession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:recoveryCsrf} -SkipHttpErrorCheck -TimeoutSec 25
    if($enabled.StatusCode -ne 200){throw 'Recovery fixture could not enable its optional engine.'}
    $proof.engineBefore=Wait-RecoveryEngine
    $proof.volume=Guest 'set -eu; docker volume create elysium-safe-308; umask 077; printf "preserved-safe-mode-data" > /mnt/elysium-data/applications/elysium.system/containers/volumes/elysium-safe-308/_data/state; sync; sha256sum /mnt/elysium-data/applications/elysium.system/containers/volumes/elysium-safe-308/_data/state'
    $proof.configurationBefore=Guest 'sha256sum /etc/elysium/containers.json /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall'
    Set-Boot safe
    $proof.scheduledSafe=Observe-Boot normal safe $true
    $proof.engineStillRunning=Wait-RecoveryEngine
    Recovery-Restart
    $proof.safe=Observe-Boot safe safe $false
    $proof.suppressed=Guest 'set -eu; if pidof dockerd; then exit 41; fi; /usr/sbin/elysiumd --containers-runtime-configuration; echo NO_ENGINE_PROCESS'
    if($proof.suppressed -notmatch 'SAFE_MODE' -or $proof.suppressed -notmatch 'NO_ENGINE_PROCESS'){throw 'Safe mode did not suppress the optional engine.'}
    $proof.safeGateway=Test-ImageGateway 'safe-mode-routing'
    Set-Boot normal
    $proof.scheduledNormal=Observe-Boot safe normal $true
    $proof.sameBootReinitialize=Guest '/usr/sbin/elysiumd --system-boot-initialize'|ConvertFrom-Json
    if($proof.sameBootReinitialize.currentMode -cne 'safe'){throw 'Restarting mode initialization changed the current boot.'}
    Recovery-Restart
    $proof.restored=Observe-Boot normal normal $false
    $proof.engineRestored=Wait-RecoveryEngine
    $proof.volumeAfter=Guest 'set -eu; docker volume inspect elysium-safe-308 >/dev/null; sha256sum /mnt/elysium-data/applications/elysium.system/containers/volumes/elysium-safe-308/_data/state'
    if($proof.volume -cne ("elysium-safe-308"+"`n"+$proof.volumeAfter) -and $proof.volume -cne ("elysium-safe-308"+"`r`n"+$proof.volumeAfter)){throw 'Container data changed across safe mode.'}
    $proof.normalGateway=Test-ImageGateway 'normal-after-safe-mode'
    # Corrupt only the disposable guest policy to check conservative boot fallback.
    $proof.invalidPolicy=Guest 'set -eu; umask 077; printf "invalid-policy" >/mnt/elysium-data/system-recovery/boot-mode.json; sync'
    Recovery-Restart
    $bad=Boot-Request
    $proof.invalidPolicyObservation=$bad.Content|ConvertFrom-Json
    if($bad.StatusCode -ne 200 -or $proof.invalidPolicyObservation.currentMode -cne 'safe' -or $null -ne $proof.invalidPolicyObservation.nextMode -or $null -ne $proof.invalidPolicyObservation.restartRequired -or $proof.invalidPolicyObservation.issue -cne 'bootPolicyUnavailable'){throw 'Invalid policy did not select conservative boot.'}
    $proof.invalidSuppressed=Guest 'set -eu; if pidof dockerd; then exit 41; fi; echo NO_ENGINE_PROCESS'
    $proof.invalidGateway=Test-ImageGateway 'invalid-boot-policy-routing'
    Set-Boot normal
    $proof.repairedPolicy=Observe-Boot safe normal $true $true
    Recovery-Restart
    $proof.repairedNormal=Observe-Boot normal normal $false
    $proof.engineAfterRepair=Wait-RecoveryEngine
    $proof.configurationAfter=Guest 'sha256sum /etc/elysium/containers.json /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall'
    if($proof.configurationAfter -cne $proof.configurationBefore){throw 'Recovery changed credentials, network or container policy.'}
    $proof.status='PASS'
}
