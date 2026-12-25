function Test-ImageContainerImport([string]$Stage,[switch]$First,$Session,[string]$Csrf) {
    if(!$facts.containerImageImport){$facts.containerImageImport=[ordered]@{status='RUNNING';observations=@()}}
    $proof=$facts.containerImageImport
    $origin="http://127.0.0.1:$httpPort"
    $api="$origin/api/v1/containers"
    $uri="$api/images/import"
    $tag='elysium-fixture:import337'
    $fileToken='Y29udGFpbmVyLXNvdXJjZS0zMzcudGFy'
    $headers=@{Origin=$origin;'X-Elysium-CSRF'=$Csrf}
    function Import-Request([string]$Uri,[string]$Body,[switch]$Anonymous,[switch]$NoCsrf,[string]$RequestOrigin=$origin) {
        $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$fresh.Cookies=$Session.Cookies}
        $requestHeaders=@{Origin=$RequestOrigin}
        if(!$NoCsrf){$requestHeaders['X-Elysium-CSRF']=$Csrf}
        Invoke-WebRequest -Uri $Uri -Method POST -WebSession $fresh -Headers $requestHeaders -ContentType application/json -Body $Body -SkipHttpErrorCheck -TimeoutSec 30
    }
    function Observe-Import {
        $result=Invoke-WebRequest -Uri $uri -WebSession $Session -TimeoutSec 10
        $value=$result.Content|ConvertFrom-Json
        if($result.StatusCode -ne 200 -or $value.schemaVersion -ne 1){throw 'Container import status endpoint failed.'}
        $value
    }
    function Import-Image([string]$Digest,[string]$ErrorName,[string]$Token=$fileToken) {
        $accepted=Import-Request $uri (@{file=$Token;sha256=$Digest}|ConvertTo-Json -Compress)
        $task=($accepted.Content|ConvertFrom-Json).task
        if($accepted.StatusCode -ne 202 -or $task.status -cne 'accepted' -or $task.id -cnotmatch '^[0-9a-f]{64}$' -or $task.archiveSha256 -cne $Digest){throw ('Container import was not accepted: '+$accepted.Content)}
        $end=(Get-Date).AddSeconds(75)
        do{
            $state=(Observe-Import).task
            if($state.id -cne $task.id){throw 'The active image import task changed identity.'}
            if($state.status -in @('failed','succeeded')){break}
            Start-Sleep -Milliseconds 250
        }while((Get-Date) -lt $end)
        if($ErrorName){
            if($state.status -cne 'failed' -or $state.error -cne $ErrorName -or $state.receipt){throw ('Unexpected refused task result: '+($state|ConvertTo-Json -Compress))}
        }elseif($state.status -cne 'succeeded' -or $state.stage -cne 'complete' -or $state.error -or $state.receipt.imageId -cne $proof.imageId -or $tag -cnotin $state.receipt.tags){
            throw ('Image import did not confirm its identity: '+($state|ConvertTo-Json -Compress))
        }
        @{accepted=$task;completed=$state}
    }
    function Set-ImportFloor([long]$Bytes) {
        $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$fresh.Cookies=$Session.Cookies
        $response=Invoke-WebRequest -Uri "$origin/api/v1/storage/files/reserve" -Method PUT -WebSession $fresh -Headers $headers -ContentType application/json -Body (@{minimumFreeBytes=$Bytes}|ConvertTo-Json -Compress) -TimeoutSec 10
        if($response.StatusCode -ne 200){throw 'Could not set the isolated storage reserve.'}
    }
    $prior=(Observe-Import).task
    if($prior){throw 'Data from a prior import task survived an elysiumd restart.'}
    if($First){
        $setup=@'
set -eu
directory=$(mktemp -d /tmp/elysium-image337.XXXXXX)
trap 'rm -r "$directory"' EXIT
mkdir "$directory/bin" "$directory/lib"
cp -L /bin/busybox "$directory/bin/busybox"
for library in /lib/*.so*; do [ ! -f "$library" ] || cp -L "$library" "$directory/lib/"; done
printf '%s' 'Elysium image import sample 337' >"$directory/imported-image.txt"
tar -C "$directory" -cf - . | docker image import --change 'CMD ["/bin/busybox","true"]' - elysium-fixture:import337
docker image save -o /tmp/elysium-import-337.tar elysium-fixture:import337
docker image rm elysium-fixture:import337 >&2
'@
        $setupOutput=Guest $setup
        $ids=[regex]::Matches($setupOutput,'(?m)^sha256:[a-f0-9]{64}\r?$')
        if($ids.Count -ne 1){throw ('The saved image does not have one immutable ID: '+$setupOutput)}
        $proof.imageId=$ids[0].Value.Trim()
        $fixture=Join-Path $case 'container-source-337.tar'
        & scp @connection -O -P $sshPort 'root@127.0.0.1:/tmp/elysium-import-337.tar' $fixture 2>$null
        if($LASTEXITCODE -ne 0){throw 'Could not capture the isolated Docker-save image.'}
        $null=Guest 'rm /tmp/elysium-import-337.tar'
        $proof.archiveBytes=(Get-Item -LiteralPath $fixture).Length
        $proof.archiveSha256=(Get-FileHash -LiteralPath $fixture).Hash.ToLowerInvariant()
        if($proof.archiveBytes -lt 4096 -or $proof.archiveBytes -gt 16MB){throw 'The generated image fixture is outside its size bound.'}
        $upload=Invoke-WebRequest -Uri "$origin/api/v1/storage/files/upload?file=$fileToken" -Method POST -WebSession $Session -Headers $headers -ContentType application/octet-stream -InFile $fixture -TimeoutSec 35
        if($upload.StatusCode -ne 201){throw 'The Docker-save sample was not uploaded to native files.'}
        $proof.upload=($upload.Content|ConvertFrom-Json)
        $body=@{file=$fileToken;sha256=$proof.archiveSha256}|ConvertTo-Json -Compress
        $proof.refusals=@{
            anonymous=[int](Import-Request $uri $body -Anonymous).StatusCode
            noCsrf=[int](Import-Request $uri $body -NoCsrf).StatusCode
            foreignOrigin=[int](Import-Request $uri $body -RequestOrigin 'http://fixture.invalid').StatusCode
            malformed=[int](Import-Request $uri '{"file":"../../outside","sha256":"bad"}').StatusCode
        }
        if($proof.refusals.anonymous -ne 401 -or $proof.refusals.noCsrf -ne 403 -or $proof.refusals.foreignOrigin -ne 403 -or $proof.refusals.malformed -ne 400){throw 'Import authorization and input boundary differs.'}
        $proof.wrongDigest=Import-Image ('0'*64) 'container_image_archive_digest_mismatch'
        $proof.missingArchive=Import-Image $proof.archiveSha256 'container_image_archive_absent' 'bWlzc2luZy0zMzcudGFy'
        $null=Guest "docker image tag $($facts.containers.image) $tag"
        try {
            $proof.conflict=Import-Image $proof.archiveSha256 'container_image_tag_conflict'
            $proof.priorTag=Guest "docker image inspect --format '{{.Id}}' $tag"
            if($proof.priorTag -cne $facts.containers.image){throw 'Import modified a preexisting tag.'}
        }finally{$null=Guest "docker image rm $tag"}
        $pool=(Invoke-WebRequest -Uri "$origin/api/v1/storage/pool" -WebSession $Session -TimeoutSec 10).Content|ConvertFrom-Json
        $oldFloor=((Invoke-WebRequest -Uri "$origin/api/v1/storage/files/reserve" -WebSession $Session -TimeoutSec 10).Content|ConvertFrom-Json).minimumFreeBytes
        Set-ImportFloor ($pool.availableBytes-64MB)
        try{$proof.spaceRefusal=Import-Image $proof.archiveSha256 'container_image_insufficient_space'}finally{Set-ImportFloor $oldFloor}
        $proof.import=Import-Image $proof.archiveSha256 ''
        if($proof.import.completed.receipt.alreadyPresent -or $proof.import.completed.receipt.archiveBytes -ne $proof.archiveBytes){throw 'The first import was reported without loading the selected file.'}
        $proof.repeated=Import-Image $proof.archiveSha256 ''
        if(!$proof.repeated.completed.receipt.alreadyPresent){throw 'Repeated import did not recognize the verified image.'}
    }
    $imageList=(Invoke-WebRequest -Uri "$api/images" -WebSession $Session -TimeoutSec 15).Content|ConvertFrom-Json
    $selected=@($imageList.images|Where-Object id -CEQ $proof.imageId)
    if($selected.Count -ne 1 -or $tag -cnotin $selected[0].tags){throw 'Imported image did not survive reboot or upgrade.'}
    $content=Invoke-WebRequest -Uri "$origin/api/v1/storage/files/download?file=$fileToken" -WebSession $Session -TimeoutSec 20
    $archiveSha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$content.Content)).ToLowerInvariant()
    if($content.StatusCode -ne 200 -or $archiveSha -cne $proof.archiveSha256){throw 'Image import modified the source upload.'}
    $launch=@{name='elysium-import-smoke-337';imageId=$proof.imageId;memoryBytes=64MB;cpuMilli=500;command=@('/bin/busybox','sleep','60')}|ConvertTo-Json -Compress
    $created=Import-Request $api $launch
    $container=($created.Content|ConvertFrom-Json).container
    if($created.StatusCode -ne 201 -or $container.imageId -cne $proof.imageId){throw ('Cannot create a container from the imported image: '+$created.Content)}
    $stateUri="$api/$($container.id)/state"
    $start=Import-Request $stateUri '{"running":true}'
    if($start.StatusCode -ne 200){throw ('Cannot start the imported image: '+$start.Content)}
    $marker=Guest "docker exec $($container.id) /bin/busybox cat /imported-image.txt"
    if($marker -cne 'Elysium image import sample 337'){throw 'The started container did not expose the imported image contents.'}
    $stop=Import-Request $stateUri '{"running":false}'
    $remove=Import-Request "$api/$($container.id)/remove" '{"preserveVolumes":true}'
    if($stop.StatusCode -ne 200 -or $remove.StatusCode -ne 200){throw 'Imported image smoke-test container could not be retired.'}
    $proof.observations+=,@{stage=$Stage;images=$imageList;archiveSha256=$archiveSha;created=($created.Content|ConvertFrom-Json);start=($start.Content|ConvertFrom-Json);marker=$marker;removed=($remove.Content|ConvertFrom-Json);gateway=(Test-ImageGateway ('container-image-import-'+$Stage))}
    if($Stage -ceq 'after-candidate-confirmation'){$proof.status='PASS'}
}
