function Test-ImageContainerRuntime([string]$Stage,[switch]$First){
    if(!$facts.Contains('containers')){$facts.containers=[ordered]@{status='RUNNING';observations=@()}}
    $proof=$facts.containers
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $login=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort"} -SkipHttpErrorCheck -TimeoutSec 10
    if($login.StatusCode -ne 200){throw 'Container observation login failed.'}
    $csrf=($login.Content|ConvertFrom-Json).csrfToken
    if('containers.write' -cnotin ($login.Content|ConvertFrom-Json).capabilities){throw 'Container control capability is missing after login.'}
    $uri="http://127.0.0.1:$httpPort/api/v1/containers/status"
    $engineUri="http://127.0.0.1:$httpPort/api/v1/containers/engine"
    function Request-Engine([string]$Body,[switch]$Anonymous,[switch]$NoCsrf,[string]$Origin="http://127.0.0.1:$httpPort") {
        # WebRequestSession retains custom headers. Only copy the cookie jar.
        $controlSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$controlSession.Cookies=$session.Cookies}
        $headers=@{Origin=$Origin}
        if(!$NoCsrf -and !$Anonymous){$headers['X-Elysium-CSRF']=$csrf}
        Invoke-WebRequest -Uri $engineUri -Method PUT -ContentType application/json -Body $Body -Headers $headers -WebSession $controlSession -SkipHttpErrorCheck -TimeoutSec 25
    }
    function Set-FixtureEngine([bool]$Enabled) {
        $response=Request-Engine (@{enabled=$Enabled}|ConvertTo-Json -Compress)
        $state=$response.Content|ConvertFrom-Json
        if($response.StatusCode -ne 200 -or $state.schemaVersion -ne 1 -or $state.state -cne 'configured' -or $state.enabled -cne $Enabled){throw ('HTTP container configuration failed: '+$response.Content)}
        $state
    }
    function Read-ContainerStatus {
        $response=Invoke-WebRequest -Uri $uri -WebSession $session -SkipHttpErrorCheck -TimeoutSec 8
        if($response.StatusCode -ne 200){throw ('Container status unavailable: '+$response.Content)}
        if($response.Content -match '/mnt/|/tmp/|/var/|DockerRootDir|daemon.json'){throw 'Container API exposed private runtime configuration.'}
        $response.Content|ConvertFrom-Json
    }
    function Wait-ContainerRunning {
        $end=(Get-Date).AddSeconds(90)
        do{
            try{$value=Read-ContainerStatus;if($value.state -ceq 'running' -and $value.enabled -and $value.available){return $value}}catch{}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Native container engine did not become usable.'
    }
    if($First){
        $proof.anonymous=(Invoke-WebRequest -Uri $uri -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        $proof.write=(Invoke-WebRequest -Uri $uri -Method POST -ContentType application/json -Body '{}' -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$csrf} -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        $proof.initial=Read-ContainerStatus
        if($proof.anonymous -ne 401 -or $proof.write -ne 405 -or !$proof.initial.available -or $proof.initial.enabled -or $proof.initial.state -cne 'disabled'){throw 'Container runtime did not start with its authenticated disabled baseline.'}
        $proof.networkBefore=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
        $proof.initialProcess=Guest 'set -eu; if pidof dockerd; then exit 41; fi; for entry in /etc/rc.d/S*dockerd; do test ! -e "$entry"; done; echo NO_ENGINE_PROCESS_OR_STOCK_BOOT_HOOK'
        $proof.controlRefusals=[ordered]@{
            anonymous=(Request-Engine '{"enabled":true}' -Anonymous).StatusCode
            missingCsrf=(Request-Engine '{"enabled":true}' -NoCsrf).StatusCode
            foreignOrigin=(Request-Engine '{"enabled":true}' -Origin 'http://foreign.example.org').StatusCode
            extraField=(Request-Engine '{"enabled":true,"path":"/tmp/invalid"}').StatusCode
            duplicateField=(Request-Engine '{"enabled":true,"enabled":false}').StatusCode
        }
        if($proof.controlRefusals.anonymous -ne 401 -or $proof.controlRefusals.missingCsrf -ne 403 -or $proof.controlRefusals.foreignOrigin -ne 403 -or $proof.controlRefusals.extraField -ne 400 -or $proof.controlRefusals.duplicateField -ne 400){throw 'Container control did not enforce session, origin and exact input.'}
        if((Read-ContainerStatus).state -cne 'disabled'){throw 'Rejected request changed engine configuration.'}
        $proof.enabled=Set-FixtureEngine $true
        $proof.running=Wait-ContainerRunning
        $proof.image=Guest @'
set -eu
mkdir -p /tmp/elysium-container-root/bin /tmp/elysium-container-root/lib /tmp/elysium-container-root/usr/lib
cp -L /bin/busybox /tmp/elysium-container-root/bin/busybox
cp -L /bin/uclient-fetch /tmp/elysium-container-root/bin/uclient-fetch
ln -s busybox /tmp/elysium-container-root/bin/sh
for library in /lib/*.so*; do
    [ -f "$library" ] || continue
    cp -L "$library" /tmp/elysium-container-root/lib/
done
for library in /usr/lib/libuclient.so* /usr/lib/libubox.so*; do
    [ -f "$library" ] || continue
    cp -L "$library" /tmp/elysium-container-root/usr/lib/
done
tar -C /tmp/elysium-container-root -cf /tmp/elysium-container-root.tar .
docker import /tmp/elysium-container-root.tar elysium-fixture:phase286
rm /tmp/elysium-container-root.tar
rm -r /tmp/elysium-container-root
'@
        if($proof.image -notmatch '^sha256:[0-9a-f]{64}$'){throw 'Fixture image import did not return its immutable identity.'}
        $hostNonce=[Guid]::NewGuid().ToString('N')
        $hostProbe=@'
set +e
docker run --rm --read-only --network host --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 32m --entrypoint /bin/uclient-fetch elysium-fixture:phase286 -T 3 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?HOSTNONCE' >/tmp/elysium-container-host.out 2>/tmp/elysium-container-host.err
printf 'EXIT:%s\n' "$?"
cat /tmp/elysium-container-host.err
printf '\nRESULT:\n'
cat /tmp/elysium-container-host.out
'@
        $proof.hostProbe=Guest ($hostProbe.Replace('HOSTNONCE',$hostNonce))
        $hostResult=[regex]::Match($proof.hostProbe,'(?s)^EXIT:(\d+)\r?\n(.*?)\r?\nRESULT:\r?\n(.*)$')
        if(!$hostResult.Success -or $hostResult.Groups[1].Value -cne '0'){throw ('Container host probe failed: '+$proof.hostProbe)}
        $proof.hostWarnings=$hostResult.Groups[2].Value
        $proof.hostNetwork=$hostResult.Groups[3].Value|ConvertFrom-Json
        if($proof.hostNetwork.nonce -cne $hostNonce -or $proof.hostNetwork.peer -notmatch '^10\.70\.1\.1[0-9]{2}$'){throw 'Host-mode container did not use the native DNS/WAN path.'}
        $proof.volume=Guest 'docker volume create elysium-fixture-286'
        if($proof.volume -cne 'elysium-fixture-286'){throw 'Container persistent volume was not created.'}
        $nonce=[Guid]::NewGuid().ToString('N');$proof.nonce=$nonce
        $seed=@'
set -eu
docker run --rm --read-only --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 32m -v elysium-fixture-286:/data --entrypoint /bin/sh elysium-fixture:phase286 -c 'umask 077; printf "%s" "NONCE" > /data/state; /bin/busybox sync'
docker run -d --name elysium-runtime-286 --restart unless-stopped --read-only --network none --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 32m --mount type=volume,source=elysium-fixture-286,target=/data,readonly --entrypoint /bin/sh elysium-fixture:phase286 -c 'test "$(/bin/busybox cat /data/state)" = "NONCE" || exit 41; exec /bin/busybox sleep 2147483647'
'@
        $proof.startOutput=Guest ($seed.Replace('NONCE',$nonce))
        $ids=[regex]::Matches($proof.startOutput,'(?m)^[0-9a-f]{64}\r?$')
        if($ids.Count -ne 1){throw 'Fixture did not create one persistent container.'}
        $proof.containerId=$ids[0].Value.Trim()
        $proof.firstRead=Guest 'docker exec elysium-runtime-286 /bin/busybox cat /data/state'
        if($proof.firstRead -cne $nonce){throw 'Running container did not read its persistent volume.'}
        $proof.disabled=Set-FixtureEngine $false
        $proof.afterDisable=Read-ContainerStatus
        if($ValidateContainerControl){
            $proof.inventoryDisabledStatus=[int](Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/containers" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
            if($proof.inventoryDisabledStatus -ne 503){throw 'Disabled engine returned a false container inventory.'}
        }
        $end=(Get-Date).AddSeconds(30)
        do{$process=Guest 'pidof dockerd || true';if(!$process){break};Start-Sleep -Milliseconds 500}while((Get-Date) -lt $end)
        if($process -or $proof.afterDisable.state -cne 'disabled' -or $proof.afterDisable.enabled){throw 'Native container disable did not stop the engine.'}
        $proof.enabledAgain=Set-FixtureEngine $true
        $null=Wait-ContainerRunning
        $proof.policyBefore=Guest 'sha256sum /etc/elysium/containers.json'
    }
    $engine=Wait-ContainerRunning
    $end=(Get-Date).AddSeconds(40)
    do{
        try{
            $identity=Guest "docker inspect --format '{{.Id}} {{.State.Status}}' elysium-runtime-286"
            $value=Guest 'docker exec elysium-runtime-286 /bin/busybox cat /data/state'
            if($identity -ceq ($proof.containerId+' running') -and $value -ceq $proof.nonce){break}
        }catch{}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($identity -cne ($proof.containerId+' running') -or $value -cne $proof.nonce){throw 'Container identity, restart policy or persistent state was not restored.'}
    $engine=Read-ContainerStatus
    $expectedContainers=if($ValidateContainerDeployment -and !$First){2}else{1}
    if($engine.state -cne 'running' -or $engine.engine.version -cne '29.6.1' -or $engine.engine.containers -ne $expectedContainers -or $engine.engine.running -ne $expectedContainers){throw 'Container API counters differ from the actual restored workload.'}
    $policy=Guest 'sha256sum /etc/elysium/containers.json'
    $network=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    if($policy -cne $proof.policyBefore -or $network -cne $proof.networkBefore){throw 'Container runtime rewrote policy or native network configuration.'}
    $proof.observations+=,@{stage=$Stage;engine=$engine;container=$identity;data=$value;policy=$policy;network=$network;gateway=(Test-ImageGateway ('containers-'+$Stage))}
    if($Stage -ceq 'after-candidate-confirmation'){$proof.status='PASS'}
    if($ValidateContainerControl){Test-ImageContainerControl $Stage -First:$First -Session $session -Csrf $csrf}
    if($ValidateContainerDeployment){Test-ImageContainerDeployment $Stage -First:$First -Session $session -Csrf $csrf}
    Write-Host ('Native container runtime verified: '+$Stage)
}
