function Test-ImageContainerDeployment([string]$Stage,[switch]$First,$Session,[string]$Csrf) {
    if(!$facts.containerDeployment){$facts.containerDeployment=[ordered]@{status='RUNNING';observations=@()}}
    $proof=$facts.containerDeployment
    $origin="http://127.0.0.1:$httpPort"
    $base="$origin/api/v1/containers"
    function Deployment-Request([string]$Suffix,[string]$Body,[switch]$Anonymous,[switch]$NoCsrf,[string]$RequestOrigin=$origin) {
        $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$fresh.Cookies=$Session.Cookies}
        $headers=@{Origin=$RequestOrigin};if(!$NoCsrf){$headers['X-Elysium-CSRF']=$Csrf}
        Invoke-WebRequest -Uri ($base+$Suffix) -Method POST -WebSession $fresh -Headers $headers -ContentType application/json -Body $Body -SkipHttpErrorCheck -TimeoutSec 40
    }
    function Deployment-Spec([string]$ApplicationName='elysium-deploy-336',[switch]$RequireExistingData) {
        $command='umask 077; if [ ! -e /data/state ]; then printf "%s" "$ELYSIUM_FIXTURE_NONCE" > /data/state; /bin/busybox sync; fi; test "$(/bin/busybox cat /data/state)" = "$ELYSIUM_FIXTURE_NONCE" || exit 41; exec /bin/busybox sleep 2147483647'
        if($RequireExistingData){$command='test "$(/bin/busybox cat /data/state)" = "$ELYSIUM_FIXTURE_NONCE" || exit 41; exec /bin/busybox sleep 2147483647'}
        @{name=$ApplicationName;imageId=$facts.containers.image;networkMode='none';memoryBytes=64MB;cpuMilli=500;dataTarget='/data';command=@('/bin/sh','-c',$command);environment=@(@{name='ELYSIUM_FIXTURE_NONCE';value=$proof.nonce},@{name='PRIVATE_FIXTURE';value=$proof.secret})}
    }
    function Deployment-Create($Spec) {
        $reply=Deployment-Request '' ($Spec|ConvertTo-Json -Compress -Depth 6)
        $value=$reply.Content|ConvertFrom-Json
        if($reply.StatusCode -ne 201 -or $value.schemaVersion -ne 1 -or $value.container.status -cne 'created' -or
            $value.container.name -cne $Spec.name -or $value.container.imageId -cne $Spec.imageId -or $value.container.id -cnotmatch '^[a-f0-9]{64}$'){
            throw ('Container creation failed: '+$reply.Content)
        }
        $value
    }
    function Deployment-State([string]$ContainerId,[bool]$Running) {
        $reply=Deployment-Request "/$ContainerId/state" (@{running=$Running}|ConvertTo-Json -Compress)
        if($reply.StatusCode -ne 200){throw ('Created container state failed: '+$reply.Content)}
        $reply.Content|ConvertFrom-Json
    }
    function Deployment-Remove([string]$ContainerId) {
        $reply=Deployment-Request "/$ContainerId/remove" '{"preserveVolumes":true}'
        $value=$reply.Content|ConvertFrom-Json
        if($reply.StatusCode -ne 200 -or $value.id -cne $ContainerId -or !$value.removed -or !$value.volumesPreserved){throw ('Container removal failed: '+$reply.Content)}
        $value
    }
    function Deployment-Read([string]$ContainerId) {
        $end=(Get-Date).AddSeconds(20)
        do{
            try{$value=Guest "docker exec $ContainerId /bin/busybox cat /data/state";if($value -ceq $proof.nonce){return $value}}catch{}
            Start-Sleep -Milliseconds 200
        }while((Get-Date) -lt $end)
        throw 'Created application did not preserve its data volume.'
    }
    $imageReply=Invoke-WebRequest -Uri "$base/images" -WebSession $Session -SkipHttpErrorCheck -TimeoutSec 12
    $images=$imageReply.Content|ConvertFrom-Json
    $image=@($images.images|Where-Object id -CEQ $facts.containers.image)
    if($imageReply.StatusCode -ne 200 -or $images.schemaVersion -ne 1 -or !$images.readOnly -or $image.Count -ne 1 -or !$image[0].platformSupported -or
        $image[0].os -cne 'linux' -or $image[0].architecture -cne 'amd64' -or 'elysium-fixture:phase286' -cnotin $image[0].tags){throw ('Local image inventory failed: '+$imageReply.Content)}
    if($First){
        $proof.nonce=[Guid]::NewGuid().ToString('N');$proof.secret='private-'+[Guid]::NewGuid().ToString('N')
        $spec=Deployment-Spec;$body=$spec|ConvertTo-Json -Compress -Depth 6
        $proof.refusals=[ordered]@{
            anonymous=[int](Deployment-Request '' $body -Anonymous).StatusCode
            missingCsrf=[int](Deployment-Request '' $body -NoCsrf).StatusCode
            foreignOrigin=[int](Deployment-Request '' $body -RequestOrigin 'http://fixture.invalid').StatusCode
            extraField=[int](Deployment-Request '' ($body.TrimEnd('}')+',"privileged":true}')).StatusCode
            anonymousImages=[int](Invoke-WebRequest -Uri "$base/images" -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        }
        $expected=@{anonymous=401;missingCsrf=403;foreignOrigin=403;extraField=400;anonymousImages=401}
        foreach($key in $expected.Keys){if($proof.refusals[$key] -ne $expected[$key]){throw "Container creation authorization differs: $key"}}
        $proof.invalid=@()
        foreach($change in @(@{memoryBytes=1},@{cpuMilli=2001},@{networkMode='bridge'},@{dataTarget='/data,source=/etc'},@{name='--privileged'},@{imageId='sample:latest'},@{environment=@(@{name='KEY';value='one'},@{name='KEY';value='two'})})){
            $bad=Deployment-Spec;foreach($key in $change.Keys){$bad[$key]=$change[$key]}
            $refused=Deployment-Request '' ($bad|ConvertTo-Json -Compress -Depth 6)
            if($refused.StatusCode -ne 400){throw ('Invalid creation input was accepted: '+$refused.Content)}
            $proof.invalid+=,[int]$refused.StatusCode
        }
        $missing=Deployment-Spec;$missing.imageId='sha256:'+('0'*64)
        $proof.missingImage=[int](Deployment-Request '' ($missing|ConvertTo-Json -Compress -Depth 6)).StatusCode
        $collision=Deployment-Spec 'elysium-runtime-286'
        $proof.nameConflict=[int](Deployment-Request '' ($collision|ConvertTo-Json -Compress -Depth 6)).StatusCode
        if($proof.missingImage -ne 404 -or $proof.nameConflict -ne 409){throw 'Image or name conflict guards differ.'}
        $foreign=Deployment-Spec 'elysium-foreign-336'
        $targetSha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes('/data'))).ToLowerInvariant()
        $volumeName="elysium-app-elysium-foreign-336-$targetSha"
        $null=Guest "docker volume create $volumeName"
        try{
            $refused=Deployment-Request '' ($foreign|ConvertTo-Json -Compress -Depth 6)
            $proof.foreignVolume=@{status=[int]$refused.StatusCode;error=($refused.Content|ConvertFrom-Json).error}
            if($proof.foreignVolume.status -ne 409 -or $proof.foreignVolume.error -cne 'container_volume_conflict'){throw ('Foreign volume was not rejected: '+$refused.Content)}
        }finally{$null=Guest "docker volume rm $volumeName"}
        $foreignId=Guest 'docker create --name elysium-unmanaged-336 --network none --entrypoint /bin/busybox elysium-fixture:phase286 true'
        if($foreignId -cnotmatch '^[a-f0-9]{64}$'){throw 'The unmanaged sample was not created.'}
        try{
            $refused=Deployment-Request "/$foreignId/remove" '{"preserveVolumes":true}'
            $proof.foreignContainer=@{status=[int]$refused.StatusCode;error=($refused.Content|ConvertFrom-Json).error}
            if($proof.foreignContainer.status -ne 409 -or $proof.foreignContainer.error -cne 'container_not_managed'){throw ('Foreign container was not rejected: '+$refused.Content)}
        }finally{$null=Guest 'docker rm elysium-unmanaged-336'}
        $proof.created=Deployment-Create $spec;$proof.persistentId=$proof.created.container.id
        $proof.duplicate=[int](Deployment-Request '' $body).StatusCode
        $proof.started=Deployment-State $proof.persistentId $true
        if($proof.duplicate -ne 409){throw 'Repeated creation replaced the original container.'}
        $proof.runningRemoval=[int](Deployment-Request "/$($proof.persistentId)/remove" '{"preserveVolumes":true}').StatusCode
        if($proof.runningRemoval -ne 409){throw 'Removal stopped or deleted a running container.'}
        $proof.resources=Guest "docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}} {{.HostConfig.Privileged}} {{json .HostConfig.CapDrop}} {{json .HostConfig.SecurityOpt}}' $($proof.persistentId)"
        if($proof.resources -cne '67108864 500000000 128 false ["ALL"] ["no-new-privileges"]'){throw ('Container resource configuration differs: '+$proof.resources)}
        $resourceProbe=@'
set -eu
pid=$(docker inspect --format '{{.State.Pid}}' SAMPLE_ID)
path=$(sed -n 's/^0:://p' "/proc/$pid/cgroup")
test -n "$path"
cat "/sys/fs/cgroup$path/memory.max" "/sys/fs/cgroup$path/cpu.max" "/sys/fs/cgroup$path/pids.max"
'@
        $proof.kernelLimits=(Guest ($resourceProbe.Replace('SAMPLE_ID',$proof.persistentId))) -split '\r?\n'
        if(($proof.kernelLimits -join ';') -cne '67108864;50000 100000;128'){throw 'The kernel did not enforce the configured memory, CPU and process limits.'}
    }
    $data=Deployment-Read $proof.persistentId
    $listingReply=Invoke-WebRequest -Uri $base -WebSession $Session -TimeoutSec 12
    $listing=$listingReply.Content|ConvertFrom-Json
    $selected=@($listing.containers|Where-Object id -CEQ $proof.persistentId)
    if($selected.Count -ne 1 -or $selected[0].status -cne 'running' -or $listingReply.Content.Contains($proof.secret)){throw 'Created container inventory leaked environment or lost identity.'}
    $proof.observations+=,@{stage=$Stage;images=$images;listing=$listing;id=$proof.persistentId;data=$data;gateway=(Test-ImageGateway ('container-deployment-'+$Stage))}
    if($Stage -ceq 'after-candidate-confirmation'){
        $proof.stopped=Deployment-State $proof.persistentId $false
        $proof.disallowedVolumeRemoval=[int](Deployment-Request "/$($proof.persistentId)/remove" '{"preserveVolumes":false}').StatusCode
        if($proof.disallowedVolumeRemoval -ne 400){throw 'Removal accepted deleting persistent volumes.'}
        $proof.removed=Deployment-Remove $proof.persistentId
        $recreated=Deployment-Create (Deployment-Spec -RequireExistingData)
        if($recreated.container.id -ceq $proof.persistentId){throw 'The removed container identity was reused.'}
        $proof.recreated=$recreated
        $null=Deployment-State $recreated.container.id $true
        $proof.recreatedData=Deployment-Read $recreated.container.id
        $null=Deployment-State $recreated.container.id $false
        $proof.recreatedRemoved=Deployment-Remove $recreated.container.id
        $proof.status='PASS'
    }
}
