function Test-ImageStorageRemoval {
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    $facts.storageRemoval=[ordered]@{status='RUNNING';receipts=@()}
    $proof=$facts.storageRemoval
    function Removal-Token([string]$Name){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')}
    function Removal-Request([string]$Path,[string]$Method='GET',[string]$Body='', [string]$Csrf=$script:secureCsrf,[switch]$Anonymous){
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$session.Cookies=$script:secureSession.Cookies}
        $headers=@{Origin="http://127.0.0.1:$httpPort"};if($Csrf){$headers['X-Elysium-CSRF']=$Csrf}
        $parameters=@{Uri=$baseUri+$Path;Method=$Method;WebSession=$session;Headers=$headers;SkipHttpErrorCheck=$true;TimeoutSec=10}
        if($Method -cne 'GET'){$parameters.ContentType='application/json';$parameters.Body=$Body}
        Invoke-WebRequest @parameters
    }
    function Removal-Recycle([string]$Name){
        $response=Removal-Request '/recycle' 'POST' (@{entry=(Removal-Token $Name)}|ConvertTo-Json -Compress)
        if($response.StatusCode -ne 200){throw ('Removal fixture recycle failed: '+$response.Content)}
        ($response.Content|ConvertFrom-Json).entry.id
    }
    function Removal-Complete([string]$Id){
        $response=Removal-Request '/recycle/removal' 'POST' (@{id=$Id;confirm=$true}|ConvertTo-Json -Compress)
        if($response.StatusCode -ne 200){throw ('Permanent removal failed: '+$response.Content)}
        $proof.receipts+=,($response.Content|ConvertFrom-Json)
    }
    $proof.anonymous=[int](Removal-Request '/recycle/removal' -Anonymous).StatusCode
    $id=Removal-Recycle '回收测试/原文件.txt'
    $proof.missingCsrf=[int](Removal-Request '/recycle/removal' 'POST' (@{id=$id;confirm=$true}|ConvertTo-Json -Compress) '').StatusCode
    $proof.missingConfirmation=[int](Removal-Request '/recycle/removal' 'POST' (@{id=$id}|ConvertTo-Json -Compress)).StatusCode
    $proof.falseConfirmation=[int](Removal-Request '/recycle/removal' 'POST' (@{id=$id;confirm=$false}|ConvertTo-Json -Compress)).StatusCode
    $proof.unknownField=[int](Removal-Request '/recycle/removal' 'POST' (@{id=$id;confirm=$true;path='/outside'}|ConvertTo-Json -Compress)).StatusCode
    $visible=Removal-Request '/recycle'
    if($proof.anonymous -ne 401 -or $proof.missingCsrf -ne 403 -or $proof.missingConfirmation -ne 400 -or $proof.falseConfirmation -ne 400 -or $proof.unknownField -ne 400 -or @((($visible.Content|ConvertFrom-Json).entries)).Count -ne 1){throw 'Permanent removal did not require explicit confirmed selection.'}
    Removal-Complete $id
    Removal-Complete $id
    $proof.restoreRemoved=[int](Removal-Request '/recycle/restore' 'POST' (@{id=$id}|ConvertTo-Json -Compress)).StatusCode
    $proof.fileAfter=[int](Removal-Request ('/download?file='+(Removal-Token '回收测试/原文件.txt'))).StatusCode
    $id=Removal-Recycle '回收目录'
    Removal-Complete $id
    $proof.directoryAfter=[int](Removal-Request ('/download?file='+(Removal-Token '回收目录/子目录/内容.txt'))).StatusCode
    $proof.listing=(Removal-Request '/recycle').Content|ConvertFrom-Json
    $proof.pending=(Removal-Request '/recycle/removal').Content|ConvertFrom-Json
    $preserved=Removal-Request ('/download?file='+(Removal-Token '回收测试/冲突保留.txt'))
    if($proof.restoreRemoved -ne 409 -or $proof.fileAfter -ne 404 -or $proof.directoryAfter -ne 404 -or @($proof.listing.entries).Count -ne 0 -or @($proof.pending.entries).Count -ne 0 -or $preserved.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$preserved.Content) -cne 'preserved conflicting bytes'){throw 'Permanent removal crossed its item boundary or remained restorable.'}
    Secure-Gateway
    $proof.originalConflictPreserved=$true;$proof.status='PASS'
}
