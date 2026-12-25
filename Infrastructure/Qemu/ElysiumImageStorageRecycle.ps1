function Test-ImageStorageRecycle([switch]$AfterRestart,[switch]$RestoreAfterUpgrade) {
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Recycle-Token([string]$Name){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')}
    function Recycle-Request([string]$Path,[string]$Method='GET',[string]$Body='', [string]$Csrf=$script:secureCsrf,[string]$Origin="http://127.0.0.1:$httpPort",[switch]$Anonymous){
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$session.Cookies=$script:secureSession.Cookies}
        $headers=@{Origin=$Origin};if($Csrf){$headers['X-Elysium-CSRF']=$Csrf}
        $args=@{Uri=$baseUri+$Path;Method=$Method;WebSession=$session;Headers=$headers;SkipHttpErrorCheck=$true;TimeoutSec=10}
        if($Method -cne 'GET'){$args.ContentType='application/json';$args.Body=$Body}
        Invoke-WebRequest @args
    }
    function Recycle-List {
        $response=Recycle-Request '/recycle'
        if($response.StatusCode -ne 200){throw ('Recycle listing failed: '+$response.Content)}
        $response.Content|ConvertFrom-Json
    }
    function Recycle-File([string]$Path){
        $response=Recycle-Request '/recycle' 'POST' (@{entry=(Recycle-Token $Path)}|ConvertTo-Json -Compress)
        if($response.StatusCode -ne 200){throw ('Recycle failed: '+$response.Content)}
        $value=$response.Content|ConvertFrom-Json
        $proof.recycleReceipts+=,$value
        $value.entry.id
    }
    function Recycle-Restore([string]$Id){
        $response=Recycle-Request '/recycle/restore' 'POST' (@{id=$Id}|ConvertTo-Json -Compress)
        if($response.StatusCode -ne 200){throw ('Restore failed: '+$response.Content)}
        $value=$response.Content|ConvertFrom-Json
        $proof.restoreReceipts+=,$value
    }
    function Recycle-Move([string]$From,[string]$To){
        $response=Recycle-Request '/move' 'POST' (@{source=(Recycle-Token $From);destination=(Recycle-Token $To)}|ConvertTo-Json -Compress)
        if($response.StatusCode -ne 200){throw ('Recycle fixture move failed: '+$response.Content)}
    }
    function Recycle-Upload([string]$Path,[string]$Bytes){
        $response=Invoke-WebRequest -Uri ($baseUri+'/upload?file='+(Recycle-Token $Path)) -Method POST -WebSession $script:secureSession -ContentType application/octet-stream -Body ([Text.Encoding]::UTF8.GetBytes($Bytes)) -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 201){throw ('Recycle fixture upload failed: '+$response.Content)}
    }
    function Recycle-Read([string]$Path){Recycle-Request ('/download?file='+(Recycle-Token $Path))}
    function Recycle-AssertBytes([string]$Path,[string]$Expected){
        $response=Recycle-Read $Path
        if($response.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$response.Content) -cne $Expected){throw ('Recycled file bytes differ: '+$Path)}
    }
    if($AfterRestart){
        $proof=$facts.storageRecycle
        $listing=Recycle-List
        if(($listing|ConvertTo-Json -Depth 8 -Compress) -cne $proof.persistedListing){throw 'Recycle list changed across restart or upgrade.'}
        $identity=Secure-Status
        $proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter;listing=$listing}
        Recycle-AssertBytes '回收测试/冲突保留.txt' 'preserved conflicting bytes'
        if($RestoreAfterUpgrade){
            Recycle-Restore $proof.fileId
            Recycle-Restore $proof.directoryId
            Recycle-AssertBytes '回收测试/原文件.txt' 'original recycled bytes'
            Recycle-AssertBytes '回收目录/子目录/内容.txt' 'nested recycled bytes'
            $proof.finalListing=Recycle-List
            if(@($proof.finalListing.entries).Count -ne 0){throw 'Restored items remain in recycle listing.'}
            $proof.bytesAfterUpgrade=$true;$proof.status='PASS'
        }
        return
    }
    $facts.storageRecycle=[ordered]@{status='RUNNING';recycleReceipts=@();restoreReceipts=@();restartChecks=@()}
    $proof=$facts.storageRecycle
    $proof.anonymous=[int](Recycle-Request '/recycle' -Anonymous).StatusCode
    $proof.emptyListing=Recycle-List
    foreach($folder in @('回收测试','回收目录','回收目录/子目录')){
        $created=Invoke-WebRequest -Uri ($baseUri+'/directories?directory='+(Recycle-Token $folder)) -Method POST -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        if($created.StatusCode -ne 201){throw ('Recycle fixture folder creation failed: '+$created.Content)}
    }
    Recycle-Upload '回收测试/原文件.txt' 'original recycled bytes'
    Recycle-Upload '回收目录/子目录/内容.txt' 'nested recycled bytes'
    $body=@{entry=(Recycle-Token '回收测试/原文件.txt')}|ConvertTo-Json -Compress
    $proof.missingCsrf=[int](Recycle-Request '/recycle' 'POST' $body '').StatusCode
    $proof.foreignOrigin=[int](Recycle-Request '/recycle' 'POST' $body $script:secureCsrf 'http://other.test').StatusCode
    $proof.invalid=[int](Recycle-Request '/recycle' 'POST' (@{entry=(Recycle-Token '../outside')}|ConvertTo-Json -Compress)).StatusCode
    $proof.unknownField=[int](Recycle-Request '/recycle' 'POST' '{"entry":"eA","path":"/outside"}').StatusCode
    $proof.invalidId=[int](Recycle-Request '/recycle/restore' 'POST' '{"id":"../outside"}').StatusCode
    if($proof.anonymous -ne 401 -or $proof.missingCsrf -ne 403 -or $proof.foreignOrigin -ne 403 -or $proof.invalid -ne 400 -or $proof.unknownField -ne 400 -or $proof.invalidId -ne 400 -or @($proof.emptyListing.entries).Count -ne 0){throw 'Recycle request protections differ.'}
    $id=Recycle-File '回收测试/原文件.txt'
    $proof.missingAfterRecycle=[int](Recycle-Read '回收测试/原文件.txt').StatusCode
    Recycle-Upload '回收测试/原文件.txt' 'preserved conflicting bytes'
    $proof.conflict=[int](Recycle-Request '/recycle/restore' 'POST' (@{id=$id}|ConvertTo-Json -Compress)).StatusCode
    Recycle-AssertBytes '回收测试/原文件.txt' 'preserved conflicting bytes'
    if($proof.conflict -ne 409 -or $proof.missingAfterRecycle -ne 404 -or @((Recycle-List).entries).Count -ne 1){throw 'Restore conflict did not preserve both items.'}
    Recycle-Move '回收测试/原文件.txt' '回收测试/冲突保留.txt'
    Recycle-Move '回收测试' '临时改名父目录'
    $proof.absentParent=[int](Recycle-Request '/recycle/restore' 'POST' (@{id=$id}|ConvertTo-Json -Compress)).StatusCode
    if($proof.absentParent -ne 404){throw 'Missing original parent did not block restore.'}
    Recycle-Move '临时改名父目录' '回收测试'
    Recycle-Restore $id
    Recycle-Restore $id
    Recycle-AssertBytes '回收测试/原文件.txt' 'original recycled bytes'
    $proof.fileId=Recycle-File '回收测试/原文件.txt'
    $proof.directoryId=Recycle-File '回收目录'
    $proof.hiddenDirectory=[int](Recycle-Read '回收目录/子目录/内容.txt').StatusCode
    if($proof.hiddenDirectory -ne 404){throw 'Recycled directory remains visible.'}
    $listing=Recycle-List
    if(@($listing.entries).Count -ne 2){throw 'Recycled file and folder are not both listed.'}
    $proof.persistedListing=$listing|ConvertTo-Json -Depth 8 -Compress
    $proof.listing=$listing
}
