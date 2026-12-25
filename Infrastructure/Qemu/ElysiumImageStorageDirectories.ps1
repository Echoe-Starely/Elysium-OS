function Test-ImageStorageDirectories([switch]$AfterRestart) {
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Folder-Token([string]$Name){
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')
    }
    function Create-UserFolder([string]$Name,[string]$Token=$script:secureCsrf) {
        $requestSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $requestSession.Cookies=$script:secureSession.Cookies
        $headers=@{Origin="http://127.0.0.1:$httpPort"}
        if($Token){$headers['X-Elysium-CSRF']=$Token}
        Invoke-WebRequest -Uri ($baseUri+'/directories?directory='+(Folder-Token $Name)) -Method POST -WebSession $requestSession -Headers $headers -SkipHttpErrorCheck -TimeoutSec 10
    }
    function Read-UserFolder([string]$Name) {
        Invoke-WebRequest -Uri ($baseUri+'?directory='+(Folder-Token $Name)) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    }
    if($AfterRestart){
        $proof=$facts.storageDirectories
        $response=Read-UserFolder '文件夹/照片 2026'
        if($response.StatusCode -ne 200 -or $response.Content -cne $proof.savedListing){throw 'Created folder content changed after restart.'}
        $identity=Secure-Status
        $proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter;listing=$response.Content}
        $proof.status='PASS'
        return
    }
    $facts.storageDirectories=[ordered]@{status='RUNNING';restartChecks=@()}
    $proof=$facts.storageDirectories
    $proof.missingCsrf=[int](Create-UserFolder 'denied' '').StatusCode
    $proof.invalid=[int](Create-UserFolder '../outside').StatusCode
    $proof.absentParent=[int](Create-UserFolder 'absent/child').StatusCode
    $rootCreated=Create-UserFolder '文件夹'
    $proof.root=[int]$rootCreated.StatusCode
    $proof.rootReceipt=$rootCreated.Content|ConvertFrom-Json
    $nestedCreated=Create-UserFolder '文件夹/照片 2026'
    $proof.nested=[int]$nestedCreated.StatusCode
    $proof.nestedReceipt=$nestedCreated.Content|ConvertFrom-Json
    $proof.conflict=[int](Create-UserFolder '文件夹').StatusCode
    $proof.fileConflict=[int](Create-UserFolder '上传文件.txt').StatusCode
    if($proof.missingCsrf -ne 403 -or $proof.invalid -ne 400 -or $proof.absentParent -ne 404 -or $proof.root -ne 201 -or $proof.nested -ne 201 -or $proof.conflict -ne 409 -or $proof.fileConflict -ne 409){throw 'Native folder creation returned unexpected admission or conflict results.'}
    $file=Folder-Token '文件夹/照片 2026/相册.txt'
    $bytes=[Text.Encoding]::UTF8.GetBytes('nested file')
    $uploaded=Invoke-WebRequest -Uri ($baseUri+'/upload?file='+$file) -Method POST -ContentType application/octet-stream -Body $bytes -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
    $proof.fileReceipt=$uploaded.Content|ConvertFrom-Json
    if($uploaded.StatusCode -ne 201){throw 'A newly created folder did not accept its file.'}
    $response=Read-UserFolder '文件夹/照片 2026'
    $proof.savedListing=$response.Content
    $listing=$response.Content|ConvertFrom-Json
    if($response.StatusCode -ne 200 -or @($listing.entries).Count -ne 1 -or $listing.entries[0].name -cne '相册.txt' -or $listing.entries[0].file -cne $file){throw 'Created folder could not be browsed using its ordinary file identifier.'}
    $download=Invoke-WebRequest -Uri ($baseUri+'/download?file='+$file) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    if($download.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetString([byte[]]$download.Content) -cne 'nested file'){throw 'Created folder file did not round-trip.'}
    $proof.nestedBytesMatched=$true
    if($ValidateStorageMove){Test-ImageStorageMove}
}
