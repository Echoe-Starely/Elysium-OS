function Test-ImageLargeFiles([switch]$AfterRestart){
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Large-Token([string]$Name){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')}
    function Large-Download([string]$Output){
        $handler=[Net.Http.HttpClientHandler]::new();$handler.CookieContainer=$script:secureSession.Cookies
        $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(120)
        $reply=$null;$file=$null;$input=$null
        try{
            $reply=$client.GetAsync(($baseUri+'/download?file='+(Large-Token 'large-file.bin')),[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            if([int]$reply.StatusCode -ne 200 -or $reply.Content.Headers.ContentLength -ne $proof.bytes){throw 'Large download length differs.'}
            $input=$reply.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
            $file=[IO.File]::Open($Output,[IO.FileMode]::CreateNew)
            $transfer=$input.CopyToAsync($file,65536)
            $inProgress=!$transfer.IsCompleted
            if(!$inProgress){throw 'Large download completed before the network probe began.'}
            $proof.downloadInProgressAtProbe=$true
            Secure-Gateway
            $health=Http '/healthz'
            if($health.StatusCode -ne 200){throw 'Management did not respond during large download.'}
            $null=$transfer.GetAwaiter().GetResult();$file.Flush($true)
        }finally{if($file){$file.Dispose()};if($input){$input.Dispose()};if($reply){$reply.Dispose()};$client.Dispose()}
        if((Get-Item -LiteralPath $Output).Length -ne $proof.bytes -or (Digest $Output) -cne $proof.sha256){throw 'Large download bytes differ.'}
    }
    if($AfterRestart){
        $proof=$facts.largeFiles;$identity=Secure-Status
        $output=Join-Path $case ('large-after-'+$identity.current.slot+'.bin')
        Large-Download $output
        $proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter;sha256=(Digest $output)}
        $proof.status='PASS'
        return
    }
    $facts.largeFiles=[ordered]@{status='RUNNING';restartChecks=@();bytes=65L*1024*1024}
    $proof=$facts.largeFiles
    $anonymous=Invoke-WebRequest -Uri ($baseUri+'/limits') -SkipHttpErrorCheck -TimeoutSec 10
    $response=Invoke-WebRequest -Uri ($baseUri+'/limits') -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    $proof.anonymous=[int]$anonymous.StatusCode;$proof.limits=$response.Content|ConvertFrom-Json
    if($proof.anonymous -ne 401 -or $response.StatusCode -ne 200 -or $proof.limits.maxUploadBytes -ne 1073741824 -or $proof.limits.maxDownloadBytes -ne 1073741824 -or $proof.limits.streamBufferBytes -ne 65536 -or $proof.limits.maxConcurrentUploads -ne 2 -or $proof.limits.maxConcurrentDownloads -ne 2){throw 'Published file transfer limits differ.'}
    function Large-RawUpload([long]$Length,[byte[]]$Bytes,[bool]$FinishSend=$true){
        $socket=[Net.Sockets.TcpClient]::new('127.0.0.1',$httpPort)
        try{
            $stream=$socket.GetStream();$stream.ReadTimeout=10000
            $cookie=$script:secureSession.Cookies.GetCookieHeader([uri]$baseUri)
            $lines=@('POST /api/v1/storage/files/upload?file=dW5maW5pc2hlZA HTTP/1.1',"Host: 127.0.0.1:$httpPort","Origin: http://127.0.0.1:$httpPort",'Content-Type: application/octet-stream',"Content-Length: $Length",'Connection: close',"Cookie: $cookie","X-Elysium-CSRF: $script:secureCsrf")
            $header=[Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n")+"`r`n`r`n")
            $stream.Write($header,0,$header.Length)
            if($Bytes.Length){$stream.Write($Bytes,0,$Bytes.Length)}
            if($FinishSend){$socket.Client.Shutdown([Net.Sockets.SocketShutdown]::Send)}
            $line=[IO.StreamReader]::new($stream).ReadLine()
            if($line -notmatch '^HTTP/1\.1 ([0-9]{3}) '){throw 'Large upload boundary returned no HTTP result.'}
            [int]$Matches[1]
        }finally{$socket.Dispose()}
    }
    $proof.oversize=Large-RawUpload 1073741825 @()
    $proof.interrupted=Large-RawUpload $proof.bytes ([Text.Encoding]::UTF8.GetBytes('partial'))
    $proof.idle=Large-RawUpload $proof.bytes @() $false
    $response=Invoke-WebRequest -Uri $baseUri -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    $proof.unpublishedEntries=@(($response.Content|ConvertFrom-Json).entries).Count
    if($proof.oversize -ne 413 -or $proof.interrupted -ne 400 -or $proof.idle -ne 400 -or $response.StatusCode -ne 200 -or $proof.unpublishedEntries -ne 0){throw 'Large upload size, interruption or idle cleanup differs.'}
    $source=Join-Path $case 'large-input.bin'
    $file=[IO.File]::Open($source,[IO.FileMode]::CreateNew)
    try{
        $block=[byte[]]::new(1024*1024)
        for($i=0;$i -lt $block.Length;$i++){$block[$i]=[byte]($i % 251)}
        for($i=0;$i -lt 65;$i++){$file.Write($block,0,$block.Length)}
        $file.Flush($true)
    }finally{$file.Dispose()}
    $proof.sha256=Digest $source
    $handler=[Net.Http.HttpClientHandler]::new();$handler.CookieContainer=$script:secureSession.Cookies
    $client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(120)
    $file=[IO.File]::OpenRead($source);$body=[Net.Http.StreamContent]::new($file,65536)
    $body.Headers.ContentType=[Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
    $body.Headers.ContentLength=$proof.bytes
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,($baseUri+'/upload?file='+(Large-Token 'large-file.bin')))
    $request.Content=$body;$null=$request.Headers.TryAddWithoutValidation('Origin',"http://127.0.0.1:$httpPort")
    $null=$request.Headers.TryAddWithoutValidation('X-Elysium-CSRF',$script:secureCsrf)
    $reply=$null
    try{
        $transfer=$client.SendAsync($request)
        $proof.uploadInProgressAtProbe=!$transfer.IsCompleted
        if(!$proof.uploadInProgressAtProbe){throw 'Large upload completed before the network probe began.'}
        Secure-Gateway
        if((Http '/healthz').StatusCode -ne 200){throw 'Management did not respond during large upload.'}
        $reply=$transfer.GetAwaiter().GetResult()
        $text=$reply.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if([int]$reply.StatusCode -ne 201){throw ('Large upload failed: '+$text)}
        $proof.receipt=$text|ConvertFrom-Json
    }finally{if($reply){$reply.Dispose()};$request.Dispose();$file.Dispose();$client.Dispose()}
    Large-Download (Join-Path $case 'large-readback.bin')
    $proof.networkDuringTransfers=$true
}
