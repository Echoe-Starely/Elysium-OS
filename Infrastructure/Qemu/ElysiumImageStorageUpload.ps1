function Test-ImageStorageUpload([switch]$AfterRestart) {
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Upload-Token([string]$Name){
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    function Upload-Listing {
        $response=Invoke-WebRequest -Uri $baseUri -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200){throw 'Uploaded files could not be listed.'}
        $response.Content
    }
    function Read-UploadedFile([string]$Token) {
        Invoke-WebRequest -Uri ($baseUri+'/download?file='+$Token) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    }
    if($AfterRestart){
        $proof=$facts.storageUpload
        $proof.afterRestart=Upload-Listing
        if($proof.afterRestart -cne $proof.savedList){throw 'Uploaded files changed after the signed system restart.'}
        $read=Read-UploadedFile (Upload-Token '上传文件.txt')
        if($read.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$read.Content) -cne '上传内容'){throw 'Uploaded content changed across system restart.'}
        $identity=Secure-Status
        $proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter;listing=$proof.afterRestart}
        $proof.status='PASS'
        return
    }
    $facts.storageUpload=[ordered]@{status='RUNNING';restartChecks=@()}
    $proof=$facts.storageUpload
    $proof.initial=Upload-Listing
    if(@(($proof.initial|ConvertFrom-Json).entries).Count){throw 'Upload fixture is not fresh.'}
    function Raw-FileUpload([string]$Name,[long]$Length,[byte[]]$Bytes,[bool]$Authenticated=$true,[bool]$Csrf=$true,[string]$Origin="http://127.0.0.1:$httpPort") {
        $socket=[Net.Sockets.TcpClient]::new('127.0.0.1',$httpPort)
        try{
            $stream=$socket.GetStream();$stream.ReadTimeout=10000
            $cookie=$script:secureSession.Cookies.GetCookieHeader([uri]$baseUri)
            $lines=@("POST /api/v1/storage/files/upload?file=$(Upload-Token $Name) HTTP/1.1","Host: 127.0.0.1:$httpPort","Origin: $Origin",'Content-Type: application/octet-stream',"Content-Length: $Length",'Connection: close')
            if($Authenticated){$lines+=,"Cookie: $cookie"}
            if($Csrf){$lines+=,"X-Elysium-CSRF: $script:secureCsrf"}
            $header=[Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n`r`n")
            $stream.Write($header,0,$header.Length)
            if($Bytes.Length){$stream.Write($Bytes,0,$Bytes.Length)}
            $socket.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
            $line=[IO.StreamReader]::new($stream).ReadLine()
            if($line -notmatch '^HTTP/1\.1 ([0-9]{3}) '){throw 'Upload did not return its HTTP result.'}
            [int]$Matches[1]
        }finally{$socket.Dispose()}
    }
    $proof.anonymous=Raw-FileUpload 'refused' 0 @() $false
    $proof.missingCsrf=Raw-FileUpload 'refused' 0 @() $true $false
    $proof.otherOrigin=Raw-FileUpload 'refused' 0 @() $true $true 'http://fixture.invalid'
    $proof.tooLarge=Raw-FileUpload 'refused' 1073741825 @()
    $proof.traversal=Raw-FileUpload '../outside' 0 @()
    $proof.interrupted=Raw-FileUpload 'unfinished' 100 ([Text.Encoding]::UTF8.GetBytes('partial'))
    if($proof.anonymous -ne 401 -or $proof.missingCsrf -ne 403 -or $proof.otherOrigin -ne 403 -or $proof.tooLarge -ne 413 -or $proof.traversal -ne 400 -or $proof.interrupted -ne 400 -or (Upload-Listing) -cne $proof.initial){throw 'Denied or interrupted uploads changed the visible files.'}
    $bytes=[Text.Encoding]::UTF8.GetBytes('上传内容')
    $proof.created=Raw-FileUpload '上传文件.txt' $bytes.Length $bytes
    $proof.duplicate=Raw-FileUpload '上传文件.txt' 4 ([Text.Encoding]::ASCII.GetBytes('new!'))
    $proof.emptyFile=Raw-FileUpload 'empty.txt' 0 @()
    $proof.absentFolder=Raw-FileUpload 'missing/file.txt' 0 @()
    if($proof.created -ne 201 -or $proof.duplicate -ne 409 -or $proof.emptyFile -ne 201 -or $proof.absentFolder -ne 404){throw 'Upload publication or duplicate protection differs.'}
    $read=Read-UploadedFile (Upload-Token '上传文件.txt')
    $empty=Read-UploadedFile (Upload-Token 'empty.txt')
    if($read.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$read.Content) -cne '上传内容' -or $empty.StatusCode -ne 200 -or $empty.RawContentLength -ne 0){throw 'Uploaded bytes did not round-trip through the ordinary file download.'}
    function Start-IncompleteUpload([string]$Name) {
        $socket=[Net.Sockets.TcpClient]::new('127.0.0.1',$httpPort)
        try{
            $stream=$socket.GetStream();$stream.ReadTimeout=10000
            $cookie=$script:secureSession.Cookies.GetCookieHeader([uri]$baseUri)
            $path='/api/v1/storage/files/upload?file='+(Upload-Token $Name)
            $request="POST $path HTTP/1.1`r`nHost: 127.0.0.1:$httpPort`r`nOrigin: http://127.0.0.1:$httpPort`r`nCookie: $cookie`r`nX-Elysium-CSRF: $script:secureCsrf`r`nContent-Type: application/octet-stream`r`nContent-Length: 100`r`nConnection: close`r`n`r`n"
            $header=[Text.Encoding]::ASCII.GetBytes($request)
            $stream.Write($header,0,$header.Length)
            $stream.WriteByte(0)
            $socket
        }catch{$socket.Dispose();throw}
    }
    $first=$null;$second=$null
    try{
        $first=Start-IncompleteUpload 'revoked-one.txt'
        $second=Start-IncompleteUpload 'revoked-two.txt'
        $end=(Get-Date).AddSeconds(8)
        do{
            $proof.concurrentLimit=Raw-FileUpload '../invalid' 0 @()
            if($proof.concurrentLimit -eq 429){break}
            if($proof.concurrentLimit -ne 400){throw 'Unexpected upload admission response.'}
            Start-Sleep -Milliseconds 200
        }while((Get-Date) -lt $end)
        $timer=[Diagnostics.Stopwatch]::StartNew()
        $proof.managementDuringUpload=[int](Http '/healthz').StatusCode
        $timer.Stop()
        $proof.managementDuringUploadMilliseconds=$timer.Elapsed.TotalMilliseconds
        if($proof.concurrentLimit -ne 429 -or $proof.managementDuringUpload -ne 200){throw 'Two uploads did not leave management available or exceeded their limit.'}
        $logout=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/logout" -Method POST -Body '{}' -ContentType application/json -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        if($logout.StatusCode -ne 200){throw 'Upload session could not be revoked.'}
        foreach($socket in @($first,$second)){
            $stream=$socket.GetStream()
            $stream.Write([byte[]]::new(99),0,99)
            $line=[IO.StreamReader]::new($stream).ReadLine()
            if($line -notmatch '^HTTP/1\.1 401 '){throw 'A revoked session published its in-flight upload.'}
        }
        $proof.revokedBeforePublication=401
    }finally{
        foreach($socket in @($first,$second)){if($socket){$socket.Dispose()}}
    }
    Secure-Login
    if($ValidateStorageDirectories){Test-ImageStorageDirectories}
    $proof.savedList=Upload-Listing
    $entries=($proof.savedList|ConvertFrom-Json).entries
    $expectedNames=if($ValidateStorageMove){'empty.txt,上传文件.txt,文件夹,移动完成,移动源'}elseif($ValidateStorageDirectories){'empty.txt,上传文件.txt,文件夹'}else{'empty.txt,上传文件.txt'}
    if(($entries.name -join ',') -cne $expectedNames -or $entries[1].sizeBytes -ne $bytes.Length){throw 'Successful uploads produced unexpected visible entries.'}
    $proof.byteReadback=$true
}
