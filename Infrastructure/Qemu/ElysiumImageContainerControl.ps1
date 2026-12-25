function Test-ImageContainerControl([string]$Stage,[switch]$First,$Session,[string]$Csrf) {
    if(!$facts.containerControl){$facts.containerControl=[ordered]@{status='RUNNING';observations=@()}}
    $proof=$facts.containerControl
    $origin="http://127.0.0.1:$httpPort"
    $base="$origin/api/v1/containers"
    $id=$facts.containers.containerId
    function Container-Request([string]$Body,[string]$ContainerId=$id,[switch]$Anonymous,[switch]$NoCsrf,[string]$RequestOrigin=$origin) {
        $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$fresh.Cookies=$Session.Cookies}
        $headers=@{Origin=$RequestOrigin}
        if(!$NoCsrf){$headers['X-Elysium-CSRF']=$Csrf}
        Invoke-WebRequest -Uri "$base/$ContainerId/state" -Method POST -WebSession $fresh -Headers $headers -ContentType application/json -Body $Body -SkipHttpErrorCheck -TimeoutSec 25
    }
    function Container-Listing {
        $reply=Invoke-WebRequest -Uri $base -WebSession $Session -SkipHttpErrorCheck -TimeoutSec 12
        $value=$reply.Content|ConvertFrom-Json
        $rows=@($value.containers|Where-Object id -CEQ $id)
        $expectedTotal=if($ValidateContainerDeployment -and !$First){2}else{1}
        if($reply.StatusCode -ne 200 -or $value.schemaVersion -ne 1 -or $value.source -cne 'openwrt' -or !$value.readOnly -or
            $value.containers.Count -ne $expectedTotal -or $rows.Count -ne 1 -or
            $rows[0].name -cne 'elysium-runtime-286' -or $rows[0].image -cne 'elysium-fixture:phase286' -or
            $rows[0].imageId -cne $facts.containers.image -or $rows[0].networkMode -cne 'none' -or
            $rows[0].restartPolicy -cne 'unless-stopped' -or
            $reply.Content -match 'PASSWORD|Env|Mounts|/mnt/|/var/run|/bin/sh|2147483647'){
            throw ('Container inventory metadata differs: '+$reply.Content)
        }
        $value
    }
    function Set-Container([bool]$Running) {
        $reply=Container-Request (@{running=$Running}|ConvertTo-Json -Compress)
        $value=$reply.Content|ConvertFrom-Json
        if($reply.StatusCode -ne 200 -or $value.schemaVersion -ne 1 -or $value.container.id -cne $id -or
            ($Running -and $value.container.status -cne 'running') -or
            (!$Running -and $value.container.status -notin @('created','exited','dead'))){
            throw ('Container state was not observed: '+$reply.Content)
        }
        $value
    }
    try {$before=Container-Listing} catch {
        $proof.inventoryDiagnostic=Guest @'
set +e
printf 'IDS\n'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin DOCKER_HOST=unix:///var/run/docker.sock DOCKER_CONFIG=/tmp/elysium-containers/client /usr/bin/docker container ls --all --no-trunc --quiet --last 129
printf 'IDS_EXIT:%s\n' "$?"
printf 'RECORD\n'
env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin DOCKER_HOST=unix:///var/run/docker.sock DOCKER_CONFIG=/tmp/elysium-containers/client /usr/bin/docker container inspect --format '{"id":{{json .Id}},"name":{{json .Name}},"image":{{json .Config.Image}},"imageId":{{json .Image}},"status":{{json .State.Status}},"exitCode":{{.State.ExitCode}},"restartCount":{{.RestartCount}},"health":{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}},"restartPolicy":{{json .HostConfig.RestartPolicy.Name}},"networkMode":{{json .HostConfig.NetworkMode}}}' elysium-runtime-286
printf 'RECORD_EXIT:%s\n' "$?"
'@
        throw
    }
    if((@($before.containers|Where-Object id -CEQ $id))[0].status -cne 'running'){throw 'Container control fixture is not running.'}
    if($First){
        if($null -ne $before.containers[0].health){throw 'A container without a health check did not report null health.'}
        $proof.unconfiguredHealthIsNull=$true
        $proof.refusals=[ordered]@{
            anonymous=[int](Container-Request '{"running":false}' -Anonymous).StatusCode
            missingCsrf=[int](Container-Request '{"running":false}' -NoCsrf).StatusCode
            foreignOrigin=[int](Container-Request '{"running":false}' -RequestOrigin 'http://fixture.invalid').StatusCode
            extraField=[int](Container-Request '{"running":false,"command":"stop"}').StatusCode
            duplicateField=[int](Container-Request '{"running":true,"running":false}').StatusCode
            shortId=[int](Container-Request '{"running":false}' 'short').StatusCode
            absent=[int](Container-Request '{"running":false}' ('0'*64)).StatusCode
            anonymousInventory=[int](Invoke-WebRequest -Uri $base -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
            inventoryQuery=[int](Invoke-WebRequest -Uri "$($base)?extra=1" -WebSession $Session -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        }
        $expected=@{anonymous=401;missingCsrf=403;foreignOrigin=403;extraField=400;duplicateField=400;shortId=400;absent=404;anonymousInventory=401;inventoryQuery=400}
        foreach($key in $expected.Keys){if($proof.refusals[$key] -ne $expected[$key]){throw "Container refusal differs: $key=$($proof.refusals[$key])"}}
        $healthyOutput=Guest 'docker run -d --name elysium-health-335 --network none --read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 32 --memory 32m --health-cmd "/bin/busybox true" --health-interval 1s --health-timeout 1s --health-retries 1 --entrypoint /bin/busybox elysium-fixture:phase286 sleep 10000'
        $proof.healthSampleStartOutput=$healthyOutput
        $healthIds=[regex]::Matches($healthyOutput,'(?m)^[a-f0-9]{64}\r?$')
        if($healthIds.Count -ne 1){throw 'The fixed health sample was not created.'}
        $healthyId=$healthIds[0].Value.Trim()
        try{
            $end=(Get-Date).AddSeconds(15)
            do{
                $reply=Invoke-WebRequest -Uri $base -WebSession $Session -TimeoutSec 12
                $snapshot=$reply.Content|ConvertFrom-Json
                $healthy=@($snapshot.containers|Where-Object id -CEQ $healthyId)
                if($healthy.Count -eq 1 -and $healthy[0].health -ceq 'healthy'){break}
                Start-Sleep -Milliseconds 200
            }while((Get-Date) -lt $end)
            if($snapshot.containers.Count -ne 2 -or $healthy.Count -ne 1 -or $healthy[0].health -cne 'healthy'){throw 'Configured container health was not observed.'}
            $proof.configuredHealthSnapshot=$snapshot
        }finally{$null=Guest 'docker rm -f elysium-health-335'}
        $null=Guest "docker pause $id"
        try{
            $paused=Container-Listing
            $proof.pausedSnapshot=$paused
            $proof.pausedRefusal=[int](Container-Request '{"running":true}').StatusCode
            if($paused.containers[0].status -cne 'paused' -or $proof.pausedRefusal -ne 409){throw 'Paused container was force changed.'}
        }finally{$null=Guest "docker unpause $id"}
    }
    $stopped=Set-Container $false
    $stoppedAgain=Set-Container $false
    $stoppedList=Container-Listing
    if((@($stoppedList.containers|Where-Object id -CEQ $id))[0].status -cne $stopped.container.status -or $stoppedAgain.container.id -cne $id){throw 'Stopped container inventory or repeated stop differs.'}
    $started=Set-Container $true
    $startTime=Guest "docker inspect --format '{{.State.StartedAt}}' $id"
    $startedAgain=Set-Container $true
    $afterTime=Guest "docker inspect --format '{{.State.StartedAt}}' $id"
    $after=Container-Listing
    $data=Guest 'docker exec elysium-runtime-286 /bin/busybox cat /data/state'
    $network=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    if((@($after.containers|Where-Object id -CEQ $id))[0].status -cne 'running' -or $startTime -cne $afterTime -or
        $data -cne $facts.containers.nonce -or $network -cne $facts.containers.networkBefore){
        throw 'Container control changed identity, persistent data or router network configuration.'
    }
    $proof.observations+=,@{stage=$Stage;before=$before;stopped=$stopped;stoppedAgain=$stoppedAgain;stoppedListing=$stoppedList;started=$started;startedAgain=$startedAgain;after=$after;data=$data;network=$network;idempotentStartTime=$startTime;gateway=(Test-ImageGateway ('container-control-'+$Stage))}
    if($Stage -ceq 'after-candidate-confirmation'){$proof.status='PASS'}
}
