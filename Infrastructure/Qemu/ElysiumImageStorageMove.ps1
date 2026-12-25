function Test-ImageStorageMove([switch]$AfterRestart) {
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Move-Token([string]$Name){
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    function Read-MovedFile([string]$Path) {
        Invoke-WebRequest -Uri ($baseUri+'/download?file='+(Move-Token $Path)) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    }
    if($AfterRestart){
        $proof=$facts.storageMove
        $file=Read-MovedFile '移动完成/重命名.txt'
        $preserved=Read-MovedFile '移动完成/已存在.txt'
        if($file.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$file.Content) -cne 'moving bytes' -or $preserved.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$preserved.Content) -cne 'existing bytes'){throw 'Moved or conflict-protected files changed after restart.'}
        $identity=Secure-Status
        $proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter}
        $proof.status='PASS'
        return
    }
    $facts.storageMove=[ordered]@{status='RUNNING';restartChecks=@()}
    $proof=$facts.storageMove
    function Move-Entry([string]$From,[string]$To,[string]$Token=$script:secureCsrf) {
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $session.Cookies=$script:secureSession.Cookies
        $headers=@{Origin="http://127.0.0.1:$httpPort"}
        if($Token){$headers['X-Elysium-CSRF']=$Token}
        $body=@{source=(Move-Token $From);destination=(Move-Token $To)}|ConvertTo-Json -Compress
        Invoke-WebRequest -Uri ($baseUri+'/move') -Method POST -WebSession $session -ContentType application/json -Body $body -Headers $headers -SkipHttpErrorCheck -TimeoutSec 10
    }
    foreach($name in @('移动源','移动目标')){
        $created=Create-UserFolder $name
        if($created.StatusCode -ne 201){throw 'Move fixture folder creation failed.'}
    }
    foreach($sample in @(@{name='移动源/原文件.txt';bytes='moving bytes'},@{name='移动目标/已存在.txt';bytes='existing bytes'})){
        $uploaded=Invoke-WebRequest -Uri ($baseUri+'/upload?file='+(Move-Token $sample.name)) -Method POST -WebSession $script:secureSession -ContentType application/octet-stream -Body ([Text.Encoding]::UTF8.GetBytes($sample.bytes)) -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        if($uploaded.StatusCode -ne 201){throw 'Move fixture file upload failed.'}
    }
    $proof.missingCsrf=[int](Move-Entry '移动源/原文件.txt' '移动源/new.txt' '').StatusCode
    $proof.traversal=[int](Move-Entry '../outside' '移动源/new.txt').StatusCode
    $proof.conflict=[int](Move-Entry '移动源/原文件.txt' '移动目标/已存在.txt').StatusCode
    $proof.descendant=[int](Move-Entry '移动源' '移动源/child').StatusCode
    if($proof.missingCsrf -ne 403 -or $proof.traversal -ne 400 -or $proof.conflict -ne 409 -or $proof.descendant -ne 400){throw 'Invalid move requests returned unexpected results.'}
    $renamed=Move-Entry '移动源/原文件.txt' '移动源/改名.txt'
    $moved=Move-Entry '移动源/改名.txt' '移动目标/重命名.txt'
    $folder=Move-Entry '移动目标' '移动完成'
    if($renamed.StatusCode -ne 200 -or $moved.StatusCode -ne 200 -or $folder.StatusCode -ne 200){throw 'An ordinary file or folder move failed.'}
    $proof.renamedReceipt=$renamed.Content|ConvertFrom-Json
    $proof.movedReceipt=$moved.Content|ConvertFrom-Json
    $proof.folderReceipt=$folder.Content|ConvertFrom-Json
    $old=Read-MovedFile '移动源/原文件.txt'
    $final=Read-MovedFile '移动完成/重命名.txt'
    $preserved=Read-MovedFile '移动完成/已存在.txt'
    if($old.StatusCode -ne 404 -or $final.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$final.Content) -cne 'moving bytes' -or $preserved.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$preserved.Content) -cne 'existing bytes'){throw 'Move changed user file content or replaced its conflicting destination.'}
    $proof.bytesPreserved=$true
}
