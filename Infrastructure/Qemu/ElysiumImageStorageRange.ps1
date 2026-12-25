function Test-ImageStorageRange([switch]$AfterRestart) {
    $base = "http://127.0.0.1:$httpPort/api/v1/storage/files"
    $fileToken = 'cmFuZ2UuYmlu'
    $downloadUrl = "$base/download?file=$fileToken"
    $session = $script:secureSession
    function Read-Part([string]$Range,[string]$Validator,[switch]$Anonymous){
        $params = @{Uri=$downloadUrl;SkipHttpErrorCheck=$true;TimeoutSec=15}
        if(!$Anonymous){$params.WebSession=$session}
        $headers = @{}
        if($Range){$headers.Range=$Range}
        if($Validator){$headers['If-Range']=$Validator}
        if($headers.Count){$params.Headers=$headers}
        Invoke-WebRequest @params
    }
    function Hash-Bytes([byte[]]$Bytes) {
        [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
    }
    if ($AfterRestart) {
        $proof=$facts.storageRange
        $part=Read-Part 'bytes=-256'
        $end=($part.Headers['Content-Range'] -join '')
        if ($part.StatusCode -ne 206 -or $end -cne 'bytes 1048320-1048575/1048576' -or
            (Hash-Bytes ([byte[]]$part.Content)) -cne $proof.suffixAfterReplacementSha256) { throw 'The suffix did not survive reset or upgrade.' }
        $boot=Secure-Status
        $proof.restarts+=@(@{slot=$boot.current.slot;counter=$boot.current.releaseCounter;status=[int]$part.StatusCode})
        $proof.status='PASS'
        return
    }
    $proof = [ordered]@{status='RUNNING';restarts=@()}
    $facts.storageRange = $proof
    $headers = @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf}
    function Push-RangeFixture([byte[]]$Bytes) {
        $response = Invoke-WebRequest -Uri "$base/upload?file=$fileToken" -WebSession $session -Method POST -Headers $headers -Body $Bytes -ContentType application/octet-stream -SkipHttpErrorCheck -TimeoutSec 15
        if ($response.StatusCode -ne 201) { throw ('Could not populate download fixture: '+$response.Content) }
    }
    $source = [byte[]]::new(1048576)
    for ($i=0; $i -lt $source.Length; $i++) { $source[$i]=[byte]($i%253) }
    Push-RangeFixture $source
    $first = Read-Part 'bytes=0-65535'
    $tag = $first.Headers['ETag'] -join ''
    if ($first.StatusCode -ne 206 -or ($first.Headers['Accept-Ranges'] -join '') -cne 'bytes' -or
        ($first.Headers['Content-Range'] -join '') -cne 'bytes 0-65535/1048576' -or $tag -cnotmatch '^"[a-f0-9]{64}"$') { throw 'The first byte range was not reported.' }
    $tail = Read-Part 'bytes=65536-' $tag
    if ($tail.StatusCode -ne 206 -or ($tail.Headers['Content-Range'] -join '') -cne 'bytes 65536-1048575/1048576' -or
        ($tail.Headers['ETag'] -join '') -cne $tag) { throw 'Download did not continue at the correct offset.' }
    $proof.originalSha256=Hash-Bytes $source
    $proof.resumedSha256=Hash-Bytes ([byte[]]($first.Content+$tail.Content))
    if ($proof.originalSha256 -cne $proof.resumedSha256) { throw 'Resumed bytes differ from the original file.' }
    $outOfRange=Read-Part 'bytes=1048576-'
    $proof.unsatisfiable=[int]$outOfRange.StatusCode
    $proof.unsatisfiableHeader=$outOfRange.Headers['Content-Range'] -join ''
    $proof.unauthorized=[int](Read-Part 'bytes=0-1' $tag -Anonymous).StatusCode
    if ($proof.unsatisfiable -ne 416 -or $proof.unsatisfiableHeader -cne 'bytes */1048576' -or $proof.unauthorized -ne 401) {
        throw 'Range authorization or unsatisfiable response differs.'
    }
    $move = Invoke-WebRequest -Uri "$base/recycle" -WebSession $session -Method POST -Headers $headers -Body '{"entry":"cmFuZ2UuYmlu"}' -ContentType application/json -SkipHttpErrorCheck -TimeoutSec 10
    if ($move.StatusCode -ne 200) { throw 'Could not replace the fixture file.' }
    $source[0]=254
    $source[$source.Length-1]=255
    Push-RangeFixture $source
    $replacement=Read-Part 'bytes=65536-' $tag
    $proof.staleValidatorStatus=[int]$replacement.StatusCode
    $proof.replacementSha256=Hash-Bytes ([byte[]]$replacement.Content)
    $proof.suffixAfterReplacementSha256=Hash-Bytes ([byte[]]($source[1048320..1048575]))
    if ($proof.staleValidatorStatus -ne 200 -or ($replacement.Headers['ETag'] -join '') -ceq $tag -or
        $proof.replacementSha256 -cne (Hash-Bytes $source)) { throw 'The stale range validator did not request the full replacement.' }
    Secure-Gateway
}
