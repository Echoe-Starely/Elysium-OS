function Test-ImageStorageExternalDownload([ValidateSet('initial','restart','upgrade')][string]$Stage) {
    if(!$facts.storageExternalDownload){$facts.storageExternalDownload=[ordered]@{status='RUNNING';checks=@()}}
    $proof=$facts.storageExternalDownload
    $origin="http://127.0.0.1:$httpPort"
    $endpoint="$origin/api/v1/storage/disks/files/download"
    $session=$script:secureSession
    $inventory=(Invoke-WebRequest -Uri "$origin/api/v1/storage/disks" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    $spare=@($inventory.disks|Where-Object {$_.capacityBytes -eq 32MB -and !$_.systemDisk -and !$_.removable})
    if($spare.Count -ne 1 -or $spare[0].mounted){throw 'The external source disk is not available.'}
    $parts=$spare[0].partitions
    $partition=$parts[0].id
    $system=@($inventory.disks|Where-Object systemDisk)
    function Read-ExternalFile([string]$Id,[string]$Token,[string]$Range,[string]$Validator,[switch]$Anonymous) {
        $params=@{
            Uri="$($endpoint)?partition=$([Uri]::EscapeDataString($Id))&file=$Token"
            SkipHttpErrorCheck=$true;TimeoutSec=20
        }
        if(!$Anonymous){
            $requestSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $requestSession.Cookies=$session.Cookies
            $params.WebSession=$requestSession
        }
        $headers=@{}
        if($Range){$headers.Range=$Range}
        if($Validator){$headers['If-Range']=$Validator}
        if($headers.Count){$params.Headers=$headers}
        Invoke-WebRequest @params
    }
    function Bytes-Sha([byte[]]$Bytes) {
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
    }
    $token='SW5ib3gvaGVsbG8udHh0'
    $full=Read-ExternalFile $partition $token
    $tag=$full.Headers.ETag -join ''
    $digest=Bytes-Sha ([byte[]]$full.Content)
    if($full.StatusCode -ne 200 -or $digest -cne '4348e3b98e8a327b34ced39c1da9e67cdb4cd5e48e4d7960607a3ae403d35f0c' -or
        $full.RawContentLength -ne 16384 -or $tag -cnotmatch '^"[a-f0-9]{64}"$' -or
        ($full.Headers['Content-Disposition'] -join '') -notmatch 'attachment;.*hello.txt'){
        throw ('External file download failed. '+$full.StatusCode+' '+$full.Content)
    }
    $first=Read-ExternalFile $partition $token 'bytes=0-1023'
    $rest=Read-ExternalFile $partition $token 'bytes=1024-' $tag
    $resumed=Bytes-Sha ([byte[]]($first.Content+$rest.Content))
    if($first.StatusCode -ne 206 -or $rest.StatusCode -ne 206 -or
        ($first.Headers['Content-Range'] -join '') -cne 'bytes 0-1023/16384' -or
        ($rest.Headers['Content-Range'] -join '') -cne 'bytes 1024-16383/16384' -or $resumed -cne $digest){
        throw 'The external file did not resume from the correct offset.'
    }
    $stale=Read-ExternalFile $partition $token 'bytes=1024-' ('"' + ('0'*64) + '"')
    $pastEnd=Read-ExternalFile $partition $token 'bytes=16384-'
    $proof.lastRangeCheck=@{
        stage=$Stage;staleStatus=[int]$stale.StatusCode;staleSha256=(Bytes-Sha ([byte[]]$stale.Content))
        outOfRangeStatus=[int]$pastEnd.StatusCode;outOfRangeHeader=($pastEnd.Headers['Content-Range'] -join '')
    }
    if($stale.StatusCode -ne 200 -or (Bytes-Sha ([byte[]]$stale.Content)) -cne $digest -or
        $pastEnd.StatusCode -ne 416 -or ($pastEnd.Headers['Content-Range'] -join '') -cne 'bytes */16384'){
        throw 'External download stale validators or bounds differ.'
    }
    $refusals=[ordered]@{
        system=[int](Read-ExternalFile $system[0].partitions[0].id $token).StatusCode
        unknownFormat=[int](Read-ExternalFile $parts[1].id $token).StatusCode
        invalidGeometry=[int](Read-ExternalFile $parts[2].id $token).StatusCode
        blockedLink=[int](Read-ExternalFile $partition 'b3V0c2lkZS9wYXNzd2Q').StatusCode
        missing=[int](Read-ExternalFile $partition 'bWlzc2luZw').StatusCode
        directory=[int](Read-ExternalFile $partition 'SW5ib3g').StatusCode
    }
    if($refusals.system -ne 409 -or $refusals.unknownFormat -ne 409 -or $refusals.invalidGeometry -ne 422 -or
        $refusals.blockedLink -ne 404 -or $refusals.missing -ne 404 -or $refusals.directory -ne 404){
        throw 'External file download guards differ.'
    }
    if($Stage -ceq 'initial'){
        $proof.anonymous=[int](Read-ExternalFile $partition $token -Anonymous).StatusCode
        $proof.duplicateFile=[int](Read-ExternalFile $partition ($token+'&file=other')).StatusCode
        if($proof.anonymous -ne 401 -or $proof.duplicateFile -ne 400){throw 'External download request authorization or exact query validation failed.'}
    }
    $after=(Invoke-WebRequest -Uri "$origin/api/v1/storage/disks" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    $observed=@($after.disks|Where-Object id -CEQ $spare[0].id)
    if($observed.Count -ne 1 -or $observed[0].mounted){throw 'External download leaked a visible mount.'}
    $native=(Invoke-WebRequest -Uri "$origin/api/v1/storage/files" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    if($native.entries.Count){throw 'External downloads copied data into native user files.'}
    $proof.checks+=,@{
        stage=$Stage;status=[int]$full.StatusCode;bytes=$full.RawContentLength;sha256=$digest
        resumedSha256=$resumed;firstRangeStatus=[int]$first.StatusCode;remainingRangeStatus=[int]$rest.StatusCode
        staleValidatorStatus=[int]$stale.StatusCode;outOfRangeStatus=[int]$pastEnd.StatusCode
        refusals=$refusals;externalMountsVisible=$false
    }
    if($Stage -ceq 'upgrade'){$proof.status='PASS'}
    Secure-Gateway
}
