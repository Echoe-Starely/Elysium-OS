function Test-ImageUploadSpace([switch]$AfterRestart){
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Space-Token([string]$Name){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')}
    function Space-Hash([byte[]]$Bytes){[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()}
    function Space-Read {
        $response=Invoke-WebRequest -Uri ($baseUri+'/download?file='+(Space-Token 'reserved-ok.bin')) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200 -or $response.RawContentLength -ne 256 -or (Space-Hash ([byte[]]$response.Content)) -cne $proof.sha256){throw 'Reserved upload retry content changed.'}
    }
    if($AfterRestart){$proof=$facts.uploadSpace;Space-Read;$identity=Secure-Status;$proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter};$proof.status='PASS';return}
    $facts.uploadSpace=[ordered]@{status='RUNNING';restartChecks=@()}
    $proof=$facts.uploadSpace
    $pool=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/storage/pool" -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    $proof.pool=$pool.Content|ConvertFrom-Json
    $margin=16L*1024*1024
    $proof.firstBytes=[long]([Math]::Floor(($proof.pool.availableBytes-$margin)*0.7/65536))*65536
    $proof.secondBytes=[long]([Math]::Floor(($proof.pool.availableBytes-$margin)*0.5/65536))*65536
    if($pool.StatusCode -ne 200 -or $proof.firstBytes -le 0 -or $proof.secondBytes -le 0 -or $proof.firstBytes -gt 1073741824 -or $proof.secondBytes -gt 1073741824 -or $proof.firstBytes+$margin -gt $proof.pool.availableBytes -or $proof.secondBytes+$margin -gt $proof.pool.availableBytes -or $proof.firstBytes+$proof.secondBytes+$margin -le $proof.pool.availableBytes){throw 'The isolated pool does not exercise competing individual admissions.'}
    function Space-Start([string]$Name,[long]$Length,[byte[]]$Bytes=@()){
        $socket=[Net.Sockets.TcpClient]::new('127.0.0.1',$httpPort)
        try{
            $stream=$socket.GetStream();$stream.ReadTimeout=10000
            $cookie=$script:secureSession.Cookies.GetCookieHeader([uri]$baseUri)
            $lines=@("POST /api/v1/storage/files/upload?file=$(Space-Token $Name) HTTP/1.1","Host: 127.0.0.1:$httpPort","Origin: http://127.0.0.1:$httpPort",'Content-Type: application/octet-stream',"Content-Length: $Length",'Connection: close',"Cookie: $cookie","X-Elysium-CSRF: $script:secureCsrf")
            $header=[Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n`r`n")
            $stream.Write($header,0,$header.Length)
            if($Bytes.Length){$stream.Write($Bytes,0,$Bytes.Length)}
            [pscustomobject]@{socket=$socket;stream=$stream}
        }catch{$socket.Dispose();throw}
    }
    function Space-Reply($Transfer){
        $reader=[IO.StreamReader]::new($Transfer.stream)
        $line=$reader.ReadLine()
        if($line -notmatch '^HTTP/1\.1 ([0-9]{3}) '){throw 'Reserved upload returned no HTTP response.'}
        $status=[int]$Matches[1]
        do{$header=$reader.ReadLine()}while($null -ne $header -and $header -cne '')
        $body=$reader.ReadToEnd()|ConvertFrom-Json
        @{status=$status;body=$body}
    }
    $first=$null;$second=$null;$retry=$null;$complete=$null
    try{
        $first=Space-Start 'reserved-source.bin' $proof.firstBytes
        Start-Sleep -Milliseconds 250
        $watch=[Diagnostics.Stopwatch]::StartNew()
        $second=Space-Start 'reserved-retry.bin' $proof.secondBytes
        $second.socket.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
        $proof.rejected=Space-Reply $second;$proof.rejectionElapsedMs=[Math]::Round($watch.Elapsed.TotalMilliseconds,3)
        if($proof.rejected.status -ne 507 -or $proof.rejected.body.error -cne 'storage_upload_space_reserved'){throw 'Competing upload did not reserve its outstanding payload space.'}
        Secure-Gateway
        if((Http '/healthz').StatusCode -ne 200){throw 'Management did not respond while upload space was reserved.'}
        $first.socket.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
        $proof.cancelled=Space-Reply $first
        $retry=Space-Start 'reserved-retry.bin' $proof.secondBytes
        $retry.socket.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
        $proof.readmitted=Space-Reply $retry
        if($proof.cancelled.status -ne 400 -or $proof.readmitted.status -ne 400 -or $proof.readmitted.body.error -cne 'storage_upload_interrupted'){throw 'Cancelled upload did not release its space admission.'}
        $bytes=[byte[]]::new(256);for($i=0;$i -lt $bytes.Length;$i++){$bytes[$i]=7}
        $proof.sha256=Space-Hash $bytes
        $complete=Space-Start 'reserved-ok.bin' 256 $bytes
        $complete.socket.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
        $proof.completed=Space-Reply $complete
        if($proof.completed.status -ne 201 -or $proof.completed.body.bytes -ne 256){throw 'Upload did not succeed after releasing reserved space.'}
    }finally{foreach($socket in @($first,$second,$retry,$complete)){if($socket){$socket.socket.Dispose()}}}
    Space-Read
    $listing=Invoke-WebRequest -Uri $baseUri -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    $names=($listing.Content|ConvertFrom-Json).entries.name
    if($listing.StatusCode -ne 200 -or 'reserved-source.bin' -cin $names -or 'reserved-retry.bin' -cin $names){throw 'A cancelled reserved upload became visible.'}
    $proof.networkDuringReservation=$true
}
