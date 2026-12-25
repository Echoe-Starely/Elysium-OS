function Test-ImageContainerIsolation {
    $facts.containerIsolation=[ordered]@{status='RUNNING';observations=@()}
    $proof=$facts.containerIsolation
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $origin="http://127.0.0.1:$httpPort"
    $login=Invoke-WebRequest -Uri "$origin/api/v1/auth/login" -Method POST -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -WebSession $session -Headers @{Origin=$origin} -SkipHttpErrorCheck -TimeoutSec 10
    if($login.StatusCode -ne 200){throw 'Container isolation login failed.'}
    $token=($login.Content|ConvertFrom-Json).csrfToken
    function Isolation-Read {
        $response=Invoke-WebRequest -Uri "$origin/api/v1/containers/recovery" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 8
        if($response.StatusCode -ne 200 -or $response.Content -match '/tmp/|command|exit_code|/usr/bin'){throw 'Container recovery observation failed or leaked private fields.'}
        $value=$response.Content|ConvertFrom-Json
        if($value.retryLimit -ne 3 -or $value.retryDelaySeconds -ne 5){throw 'Recovery view differs from the installed service restart policy.'}
        $proof.observations+=,$value
        $value
    }
    function Isolation-Enable {
        $response=Invoke-WebRequest -Uri "$origin/api/v1/containers/engine" -Method PUT -ContentType application/json -Body '{"enabled":true}' -WebSession $session -Headers @{Origin=$origin;'X-Elysium-CSRF'=$token} -SkipHttpErrorCheck -TimeoutSec 25
        if($response.StatusCode -ne 200){throw 'Administrator did not restore container execution.'}
    }
    function Isolation-Wait([string]$Expected) {
        $end=(Get-Date).AddSeconds(60)
        do{
            $observed=Isolation-Read
            if($observed.state -ceq $Expected){
                if($Expected -cne 'running'){return $observed}
                $engine=Invoke-WebRequest -Uri "$origin/api/v1/containers/status" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 8
                if($engine.StatusCode -eq 200 -and ($engine.Content|ConvertFrom-Json).state -ceq 'running'){return $observed}
            }
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw "Optional engine did not reach $Expected."
    }
    $proof.anonymous=(Invoke-WebRequest -Uri "$origin/api/v1/containers/recovery" -SkipHttpErrorCheck -TimeoutSec 8).StatusCode
    if($proof.anonymous -ne 401 -or (Isolation-Read).state -cne 'disabled'){throw 'Unexpected initial container recovery state.'}
    Isolation-Enable
    $proof.running=Isolation-Wait running
    $proof.volume=Guest 'set -eu; docker volume create elysium-isolation-313; umask 077; printf "survive-engine-failure" > /mnt/elysium-data/applications/elysium.system/containers/volumes/elysium-isolation-313/_data/state; sync; sha256sum /mnt/elysium-data/applications/elysium.system/containers/volumes/elysium-isolation-313/_data/state'
    $proof.policy=Guest 'sha256sum /etc/elysium/containers.json /etc/config/network /etc/config/firewall /etc/config/dhcp /etc/elysium/auth/admin.json'
    $proof.injected=Guest 'set -eu; umask 077; printf "invalid engine configuration" > /tmp/elysium-containers/daemon.json; sync; kill -TERM $(pidof dockerd); echo ENGINE_CONFIG_FAULT'
    $proof.isolated=Isolation-Wait isolated
    if(!$proof.isolated.requiresManualRetry){throw 'An exhausted optional runtime did not require explicit retry.'}
    $proof.nativeState=Guest 'ubus call service list "{\"name\":\"elysium-containers\"}"'
    $state=$proof.nativeState|ConvertFrom-Json
    if($state.'elysium-containers'.instances.instance1.running -or $state.'elysium-containers'.instances.instance1.PSObject.Properties.Name -contains 'respawn'){throw 'Native process manager continued retrying after isolation.'}
    $proof.nativeFailures=Guest 'logread | grep -E "elysium-containers.*crash loop|dockerd.*invalid" || true'
    if($proof.nativeFailures -notmatch 'crash loop 4 crashes'){throw 'Native supervision did not enforce the three-retry budget.'}
    $proof.gateway=Test-ImageGateway 'optional-container-isolated'
    Start-Sleep -Seconds 7
    $proof.stillIsolated=Isolation-Read
    $proof.stopped=Guest 'set -eu; if pidof dockerd; then exit 41; fi; echo OPTIONAL_PROCESS_STOPPED'
    if($proof.stillIsolated.state -cne 'isolated'){throw 'Optional engine resumed without administrator action.'}
    Isolation-Enable
    $proof.recovered=Isolation-Wait running
    $proof.dataAfter=Guest 'set -eu; docker volume inspect elysium-isolation-313 >/dev/null; sha256sum /mnt/elysium-data/applications/elysium.system/containers/volumes/elysium-isolation-313/_data/state'
    if($proof.volume -cne ("elysium-isolation-313"+"`n"+$proof.dataAfter) -and $proof.volume -cne ("elysium-isolation-313"+"`r`n"+$proof.dataAfter)){throw 'Optional engine recovery changed its data.'}
    $proof.policyAfter=Guest 'sha256sum /etc/elysium/containers.json /etc/config/network /etc/config/firewall /etc/config/dhcp /etc/elysium/auth/admin.json'
    if($proof.policyAfter -cne $proof.policy){throw 'Optional engine recovery changed system or network policy.'}
    $proof.gatewayAfter=Test-ImageGateway 'optional-container-recovered'
    $proof.status='PASS'
}
