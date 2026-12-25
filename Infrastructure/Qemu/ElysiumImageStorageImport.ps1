function Test-ImageStorageImport([ValidateSet('initial','restart','upgrade')][string]$Stage) {
    if(!$facts.storageImport){$facts.storageImport=[ordered]@{status='RUNNING';checks=@()}}
    $proof=$facts.storageImport
    $origin="http://127.0.0.1:$httpPort"
    $base="$origin/api/v1/storage"
    $session=$script:secureSession
    $headers=@{Origin=$origin;'X-Elysium-CSRF'=$script:secureCsrf}
    $inventory=(Invoke-WebRequest -Uri "$base/disks" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    $spare=@($inventory.disks|Where-Object {$_.capacityBytes -eq 32MB -and !$_.systemDisk -and !$_.removable})
    if($spare.Count -ne 1 -or $spare[0].mounted){throw 'The external import source is not identified.'}
    $partition=$spare[0].partitions[0].id
    $system=@($inventory.disks|Where-Object systemDisk)
    $source='SW5ib3gvaGVsbG8udHh0'
    $destination='aW1wb3J0ZWQudHh0'
    function Import-Request([string]$Body,[hashtable]$WriteHeaders=$headers,[switch]$Anonymous) {
        $args=@{Uri="$base/files/import";Method='POST';Body=$Body;Headers=$WriteHeaders;ContentType='application/json';SkipHttpErrorCheck=$true;TimeoutSec=20}
        if(!$Anonymous){
            $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
            $fresh.Cookies=$session.Cookies
            $args.WebSession=$fresh
        }
        Invoke-WebRequest @args
    }
    function Import-Body([string]$Id=$partition,[string]$From=$source,[string]$To=$destination) {
        @{partition=$Id;source=$From;destination=$To}|ConvertTo-Json -Compress
    }
    function Import-Listing {
        (Invoke-WebRequest -Uri "$base/files" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    }
    function Read-Imported {
        $read=Invoke-WebRequest -Uri "$base/files/download?file=$destination" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
        $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$read.Content)).ToLowerInvariant()
        if($read.StatusCode -ne 200 -or $read.RawContentLength -ne 16384 -or $digest -cne '4348e3b98e8a327b34ced39c1da9e67cdb4cd5e48e4d7960607a3ae403d35f0c'){
            throw 'Imported file bytes differ from the external source.'
        }
        $digest
    }
    function Set-ImportReserve([long]$Minimum) {
        $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$fresh.Cookies=$session.Cookies
        $reply=Invoke-WebRequest -Uri "$base/files/reserve" -WebSession $fresh -Method PUT -Body (@{minimumFreeBytes=$Minimum}|ConvertTo-Json -Compress) -Headers $headers -ContentType application/json -SkipHttpErrorCheck -TimeoutSec 10
        if($reply.StatusCode -ne 200){throw ('Import reserve setup failed: '+$reply.Content)}
    }
    if($Stage -ceq 'initial'){
        if((Import-Listing).entries.Count){throw 'Import fixture is not fresh.'}
        $body=Import-Body
        $proof.refusals=[ordered]@{
            anonymous=[int](Import-Request $body -Anonymous).StatusCode
            missingCsrf=[int](Import-Request $body @{Origin=$origin}).StatusCode
            crossOrigin=[int](Import-Request $body @{Origin='http://fixture.invalid';'X-Elysium-CSRF'=$script:secureCsrf}).StatusCode
            extraField=[int](Import-Request ($body.TrimEnd('}')+',"extra":true}')).StatusCode
            duplicateField=[int](Import-Request ($body.TrimEnd('}')+',"source":"other"}')).StatusCode
            system=[int](Import-Request (Import-Body $system[0].partitions[0].id)).StatusCode
            unknownFormat=[int](Import-Request (Import-Body $spare[0].partitions[1].id)).StatusCode
            invalidGeometry=[int](Import-Request (Import-Body $spare[0].partitions[2].id)).StatusCode
            blockedLink=[int](Import-Request (Import-Body $partition 'b3V0c2lkZS9wYXNzd2Q')).StatusCode
            missingSource=[int](Import-Request (Import-Body $partition 'bWlzc2luZw')).StatusCode
            missingDirectory=[int](Import-Request (Import-Body $partition $source 'bWlzc2luZy9maWxlLnR4dA')).StatusCode
            traversal=[int](Import-Request (Import-Body $partition $source 'Li4vb3V0c2lkZQ')).StatusCode
            invalidPartition=[int](Import-Request (Import-Body '0254:17')).StatusCode
        }
        $expected=@{anonymous=401;missingCsrf=403;crossOrigin=403;extraField=400;duplicateField=400;system=409;unknownFormat=409;invalidGeometry=422;blockedLink=404;missingSource=404;missingDirectory=404;traversal=400;invalidPartition=400}
        foreach($key in $expected.Keys){if($proof.refusals[$key] -ne $expected[$key]){throw "Import refusal differs: $key=$($proof.refusals[$key])"}}
        $pool=(Invoke-WebRequest -Uri "$base/pool" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
        $proof.reserveFloor=$pool.availableBytes-4096L
        Set-ImportReserve $proof.reserveFloor
        try{
            $blocked=Import-Request $body
            $proof.reserveRefusal=@{status=[int]$blocked.StatusCode;error=($blocked.Content|ConvertFrom-Json).error}
            if($proof.reserveRefusal.status -ne 507 -or $proof.reserveRefusal.error -cne 'storage_upload_reserve_protected'){throw ('Import bypassed native free-space protection: '+$blocked.Content)}
        }finally{Set-ImportReserve 16777216L}
        if((Import-Listing).entries.Count){throw 'Refused imports published a partial file.'}

        # Receiving network uploads and local imports share the same two permits.
        function Hold-Upload {
            $socket=[Net.Sockets.TcpClient]::new('127.0.0.1',$httpPort)
            try{
                $stream=$socket.GetStream()
                $cookie=$session.Cookies.GetCookieHeader([uri]$origin)
                $wire="POST /api/v1/storage/files/upload?file=aW5jb21wbGV0ZQ HTTP/1.1`r`nHost: 127.0.0.1:$httpPort`r`nOrigin: $origin`r`nCookie: $cookie`r`nX-Elysium-CSRF: $script:secureCsrf`r`nContent-Type: application/octet-stream`r`nContent-Length: 100`r`nConnection: close`r`n`r`nx"
                $raw=[Text.Encoding]::ASCII.GetBytes($wire);$stream.Write($raw,0,$raw.Length)
                $socket
            }catch{$socket.Dispose();throw}
        }
        $one=$null;$two=$null
        try{
            $one=Hold-Upload;$two=Hold-Upload
            $end=(Get-Date).AddSeconds(3)
            do{
                $probe=Import-Request (Import-Body $partition '!')
                $proof.sharedUploadLimit=[int]$probe.StatusCode
                if($proof.sharedUploadLimit -eq 429){break}
                if($proof.sharedUploadLimit -ne 400){throw 'Unexpected shared upload admission result.'}
                Start-Sleep -Milliseconds 50
            }while((Get-Date) -lt $end)
            if($proof.sharedUploadLimit -ne 429){throw 'Imports did not share the two existing upload permits.'}
            $proof.managementDuringTransfer=[int](Http '/healthz').StatusCode
            if($proof.managementDuringTransfer -ne 200){throw 'Import admission blocked management.'}
        }finally{if($one){$one.Dispose()};if($two){$two.Dispose()}}
        $end=(Get-Date).AddSeconds(8)
        do{
            $created=Import-Request $body
            if($created.StatusCode -ne 429){break}
            Start-Sleep -Milliseconds 100
        }while((Get-Date) -lt $end)
        $proof.created=@{status=[int]$created.StatusCode;receipt=($created.Content|ConvertFrom-Json)}
        if($created.StatusCode -ne 201 -or $proof.created.receipt.schemaVersion -ne 1 -or $proof.created.receipt.bytes -ne 16384 -or $proof.created.receipt.file -cne $destination){throw ('Import failed: '+$created.Content)}
    }
    $digest=Read-Imported
    $duplicate=Import-Request (Import-Body)
    if($duplicate.StatusCode -ne 409 -or ($duplicate.Content|ConvertFrom-Json).error -cne 'storage_file_exists' -or (Read-Imported) -cne $digest){throw 'Import replaced an existing file.'}
    $list=Import-Listing
    if($list.entries.Count -ne 1 -or $list.entries[0].file -cne $destination -or $list.entries[0].sizeBytes -ne 16384){throw 'Imported file did not enter the ordinary native file list.'}
    $after=(Invoke-WebRequest -Uri "$base/disks" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    $observed=@($after.disks|Where-Object id -CEQ $spare[0].id)
    if($observed.Count -ne 1 -or $observed[0].mounted){throw 'Import leaked an external mount.'}
    $identity=Secure-Status
    $proof.checks+=,@{stage=$Stage;sha256=$digest;bytes=16384;duplicateStatus=[int]$duplicate.StatusCode;slot=$identity.current.slot;releaseCounter=$identity.current.releaseCounter;externalMountsVisible=$false}
    if($Stage -ceq 'upgrade'){$proof.status='PASS'}
    Secure-Gateway
}
