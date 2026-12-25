function Test-ImageStorageDownload($Session,$Root,$Folder) {
    $facts.storageDownload=[ordered]@{status='RUNNING'}
    $proof=$facts.storageDownload
    $uri="http://127.0.0.1:$httpPort/api/v1/storage/files/download?file="
    function File-Token([string]$Name){
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    function Download-File([string]$Token,[Microsoft.PowerShell.Commands.WebRequestSession]$WebSession=$Session){
        $params=@{Uri=($uri+$Token);SkipHttpErrorCheck=$true;TimeoutSec=15}
        if($WebSession){$params.WebSession=$WebSession}
        Invoke-WebRequest @params
    }
    $normal=($Root.entries|Where-Object name -ceq 'notes.txt').file
    $nested=$Folder.entries[0].file
    if(!$normal -or !$nested){throw 'File listing did not supply download identifiers.'}
    $proof.anonymous=[int](Download-File $normal $null).StatusCode
    $proof.missing=[int](Download-File (File-Token 'absent.txt')).StatusCode
    $proof.link=[int](Download-File (File-Token 'linked')).StatusCode
    $proof.hardlink=[int](Download-File (File-Token 'hardlinked')).StatusCode
    $proof.special=[int](Download-File (File-Token 'fifo')).StatusCode
    $proof.mount=[int](Download-File (File-Token 'mounted')).StatusCode
    $proof.directory=[int](Download-File (File-Token '照片 2026')).StatusCode
    $proof.invalid=[int](Download-File (File-Token '../system-update/candidate.elyupd')).StatusCode
    if($proof.anonymous -ne 401 -or $proof.missing -ne 404 -or $proof.link -ne 404 -or $proof.hardlink -ne 404 -or $proof.special -ne 404 -or $proof.mount -ne 404 -or $proof.directory -ne 404 -or $proof.invalid -ne 400){throw 'Download admission exposed an unsupported file.'}
    foreach($sample in @(@{token=$normal;size=5;name='notes.txt';value='hello'},@{token=$nested;size=8;name='example.jpg';value='12345678'})){
        $response=Download-File $sample.token
        $received=[Text.Encoding]::UTF8.GetString([byte[]]$response.Content)
        $attachment=($response.Headers['Content-Disposition'] -join '')
        if($response.StatusCode -ne 200 -or $response.RawContentLength -ne $sample.size -or $received -cne $sample.value -or !$attachment.EndsWith("filename*=UTF-8''"+$sample.name) -or ($response.Headers['Content-Type'] -join '') -cne 'application/octet-stream'){throw 'Actual attachment differed from the original file.'}
    }
    $proof.ordinaryBytesMatched=$true
    $proof.downloadHash=Guest 'set -eu; umask 077; pool=/mnt/elysium-data/files; dd if=/dev/zero of="$pool/照片.jpg" bs=1048576 count=16 2>/dev/null; dd if=/dev/zero of="$pool/too-large" bs=1 count=1 seek=1073741824 2>/dev/null; sha256sum "$pool/照片.jpg" | cut -d " " -f 1'
    $proof.oversize=[int](Download-File (File-Token 'too-large')).StatusCode
    if($proof.oversize -ne 413){throw 'File transfer size limit did not reject an oversized file.'}
    $large=File-Token '照片.jpg'
    function Start-BlockedDownload {
        $socket=[Net.Sockets.TcpClient]::new()
        try{
            $socket.ReceiveBufferSize=4096
            $socket.Connect('127.0.0.1',$httpPort)
            $stream=$socket.GetStream();$stream.ReadTimeout=5000
            $target='/api/v1/storage/files/download?file='+$large
            $authority="127.0.0.1:$httpPort"
            $cookie=$Session.Cookies.GetCookieHeader([uri]$uri)
            $request="GET $target HTTP/1.1`r`nHost: $authority`r`nCookie: $cookie`r`nConnection: close`r`n`r`n"
            $wire=[Text.Encoding]::ASCII.GetBytes($request)
            $stream.Write($wire,0,$wire.Length)
            $reader=[IO.StreamReader]::new($stream)
            if($reader.ReadLine() -notmatch '^HTTP/1\.1 200 '){throw 'Streaming test did not start.'}
            $socket
        }catch{$socket.Dispose();throw}
    }
    $first=$null;$second=$null
    try{
        $first=Start-BlockedDownload
        $second=Start-BlockedDownload
        $proof.thirdTransfer=[int](Download-File $normal).StatusCode
        $proof.managementDuringTransfer=[int](Http '/healthz').StatusCode
        $nonce=[Guid]::NewGuid().ToString('N')
        $proof.gatewayDuringTransfer=Client "wget -T 2 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?$nonce'" | ConvertFrom-Json
        if($proof.thirdTransfer -ne 429 -or $proof.managementDuringTransfer -ne 200 -or $proof.gatewayDuringTransfer.nonce -cne $nonce){throw 'Concurrent transfers exceeded their admission limit or interrupted gateway traffic.'}
    }finally{
        foreach($socket in @($first,$second)){if($socket){$socket.Dispose()}}
    }
    $end=(Get-Date).AddSeconds(8)
    do{
        $probe=Download-File $normal
        if($probe.StatusCode -eq 200){break}
        if($probe.StatusCode -ne 429){throw 'Download admission changed after disconnect.'}
        Start-Sleep -Milliseconds 250
    }while((Get-Date) -lt $end)
    if($probe.StatusCode -ne 200){throw 'Interrupted downloads did not release their admission slots.'}
    $output=Join-Path $case 'downloaded-storage-fixture.bin'
    try{
        $response=Invoke-WebRequest -Uri ($uri+$large) -WebSession $Session -OutFile $output -PassThru -SkipHttpErrorCheck -TimeoutSec 40
        $proof.retriedHash=Digest $output
        $proof.unicodeFilename=($response.Headers['Content-Disposition'] -join '')
        if($response.StatusCode -ne 200 -or $proof.retriedHash -cne $proof.downloadHash -or !$proof.unicodeFilename.EndsWith("filename*=UTF-8''%E7%85%A7%E7%89%87.jpg")){throw 'File transfer after disconnect did not return the original Unicode attachment.'}
    }finally{if(Test-Path -LiteralPath $output){Remove-Item -LiteralPath $output}}
    $null=Guest 'rm -f -- /mnt/elysium-data/files/照片.jpg /mnt/elysium-data/files/too-large'
    $proof.status='PASS'
}
