function Test-ImageUpdateUpload([string]$PreviousBoot){
    $facts.updateUpload=[ordered]@{status='RUNNING';phase='admission'}
    $proof=$facts.updateUpload
    $signedPath=(Resolve-Path -LiteralPath $UploadManifest).ProviderPath
    $signed=Get-Content -LiteralPath $signedPath -Raw|ConvertFrom-Json
    $bundle=(Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $signedPath) $signed.bundle.filename)).ProviderPath
    if($signed.status -cne 'BUILT' -or !$signed.development -or (Digest $bundle) -cne $signed.bundle.sha256){throw 'Invalid signed upload fixture input.'}
    $uri=[uri]"http://127.0.0.1:$httpPort/api/v1/system/update/upload"
    function Raw-Upload([long]$Length,[bool]$Login,[bool]$Csrf,[string]$Origin=$uri.Authority,[byte[]]$Bytes=@()){
        $tcp=[Net.Sockets.TcpClient]::new($uri.Host,$uri.Port)
        try{
            $stream=$tcp.GetStream();$stream.ReadTimeout=10000
            $rows=@("POST $($uri.AbsolutePath) HTTP/1.1","Host: $($uri.Authority)","Origin: http://$Origin",'Connection: close','Content-Type: application/octet-stream',"Content-Length: $Length")
            if($Login){$rows+=,"Cookie: $($session.Cookies.GetCookieHeader($uri))"}
            if($Csrf){$rows+=,"X-Elysium-CSRF: $script:updateStatusCsrf"}
            $crlf=[string][char]13+[char]10
            $wire=[Text.Encoding]::ASCII.GetBytes(($rows -join $crlf)+$crlf+$crlf)
            $stream.Write($wire,0,$wire.Length)
            if($Bytes.Length){$stream.Write($Bytes,0,$Bytes.Length)}
            $tcp.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)
            $reader=[IO.StreamReader]::new($stream)
            $line=$reader.ReadLine()
            if($line -notmatch '^HTTP/1\.1 ([0-9]{3}) '){throw "No upload HTTP response: $line"}
            [int]$Matches[1]
        }finally{$tcp.Dispose()}
    }
    $proof.anonymous=Raw-Upload $signed.bundle.bytes $false $false
    $proof.missingCsrf=Raw-Upload $signed.bundle.bytes $true $false
    $proof.crossOrigin=Raw-Upload $signed.bundle.bytes $true $true 'localhost.invalid'
    $proof.oversize=Raw-Upload 900000000 $true $true
    $proof.interrupted=Raw-Upload $signed.bundle.bytes $true $true $uri.Authority ([byte[]]::new(65536))
    if($proof.anonymous -ne 401 -or $proof.missingCsrf -ne 403 -or $proof.crossOrigin -ne 403 -or $proof.oversize -ne 413 -or $proof.interrupted -ne 400){throw 'Upload admission or interrupted transfer did not fail as expected.'}
    $proof.noFilesAfterDenials=Guest 'set -eu; test ! -e /mnt/elysium-data/system-update/candidate.elyupd; test ! -e /mnt/elysium-data/system-update/.incoming.elyupd; echo NO_UPLOAD_FILES'
    $proof.phase='transfer'
    $params=@{Uri=$uri;Method='POST';ContentType='application/octet-stream';InFile=$bundle;TimeoutSec=360;SkipHttpErrorCheck=$true;WebSession=$session;Headers=@{Origin="http://$($uri.Authority)";'X-Elysium-CSRF'=$script:updateStatusCsrf}}
    $uploaded=Invoke-WebRequest @params
    $proof.httpStatus=$uploaded.StatusCode
    $proof.staged=$uploaded.Content|ConvertFrom-Json
    if($uploaded.StatusCode -ne 201 -or $proof.staged.status -cne 'staged' -or $proof.staged.manifestSha256 -cne $signed.manifestSha256 -or $proof.staged.releaseCounter -cne [string]$signed.manifest.releaseCounter -or $proof.staged.bytes -ne $signed.bundle.bytes){throw ('Real signed update upload failed: '+$uploaded.Content)}
    $proof.guestDigest=Guest 'set -eu; test ! -e /mnt/elysium-data/system-update/.incoming.elyupd; sha256sum /mnt/elysium-data/system-update/candidate.elyupd'
    if($proof.guestDigest -notmatch "^$($signed.bundle.sha256) "){throw 'Staged update bytes differ from the signed input.'}
    $proof.duplicate=Raw-Upload $signed.bundle.bytes $true $true
    if($proof.duplicate -ne 409){throw 'A second upload would replace the verified staged bundle.'}
    & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
    ManagementLink $false;$proof.wiredAfterReboot=WiredHealth $true;ManagementLink $true
    $proof.bootAfter=Boot $PreviousBoot
    Login-UpdateStatus
    $proof.afterReboot=Guest 'sha256sum /mnt/elysium-data/system-update/candidate.elyupd'
    if($proof.afterReboot -cne $proof.guestDigest){throw 'Staged upload did not survive reboot.'}
    $proof.snapshot=(Update-Api).Content|ConvertFrom-Json
    if($proof.snapshot.current.slot -cne 'A' -or $proof.snapshot.phase -cne 'idle'){throw 'Upload attempted to install or schedule a system.'}
    if($ValidateUpdateTasks){Test-ImageUpdateTasks $proof.bootAfter}
    $delete=@{Uri=$uri;Method='DELETE';TimeoutSec=10;SkipHttpErrorCheck=$true;WebSession=$session;Headers=@{Origin="http://$($uri.Authority)";'X-Elysium-CSRF'=$script:updateStatusCsrf}}
    $discard=Invoke-WebRequest @delete
    if($discard.StatusCode -ne 200 -or ($discard.Content|ConvertFrom-Json).status -cne 'discarded'){throw 'Verified staged file could not be discarded.'}
    $proof.discardStatus=$discard.StatusCode
    $proof.afterDiscard=Guest 'set -eu; test ! -e /mnt/elysium-data/system-update/candidate.elyupd; echo UPLOAD_REMOVED'
    if((Digest $bundle) -cne $signed.bundle.sha256){throw 'Upload changed its signed host input.'}
    $proof.gateway=Test-ImageGateway 'after-upload-and-reboot'
    $proof.status='PASS';$proof.phase='complete'
}
