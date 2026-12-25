function Test-ImageStoragePage([switch]$AfterRestart){
    $baseUri="http://127.0.0.1:$httpPort/api/v1/storage/files"
    function Page-Token([string]$Name){[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Name)).TrimEnd('=').Replace('+','-').Replace('/','_')}
    $directory=Page-Token '大目录'
    function Page-Read([string]$Query,[switch]$Anonymous){
        $parameters=@{Uri=$baseUri+'/page'+$Query;SkipHttpErrorCheck=$true;TimeoutSec=10}
        if(!$Anonymous){$parameters.WebSession=$script:secureSession}
        Invoke-WebRequest @parameters
    }
    function Page-All {
        $cursor=$null;$names=[Collections.Generic.List[string]]::new();$pages=@();$seen=[Collections.Generic.HashSet[string]]::new()
        do{
            $query='?directory='+$directory
            if($cursor){$query+='&cursor='+$cursor}
            $response=Page-Read $query
            if($response.StatusCode -ne 200){throw ('Paged listing failed: '+$response.Content)}
            $page=$response.Content|ConvertFrom-Json
            if(@($page.entries).Count -gt 128){throw 'Directory page exceeded its limit.'}
            foreach($entry in $page.entries){if(!$seen.Add($entry.name)){throw 'Paged directory repeated a file.'};if($entry.kind -cne 'file' -or $entry.sizeBytes -ne 0 -or $null -ne $entry.directory -or $entry.file -cne (Page-Token ('大目录/'+$entry.name))){throw 'Paged file metadata or identifier differs.'};$names.Add($entry.name)}
            $pages+=,$page;$cursor=$page.nextCursor
            if($pages.Count -gt 20){throw 'Directory continuation failed to finish.'}
        }while($cursor)
        $expected=@(0..999|ForEach-Object {'entry-{0:d4}.txt' -f $_})
        if($names.Count -ne 1000 -or ($names -join ',') -cne ($expected -join ',') -or $pages.Count -ne 8){throw 'Paged directory lost files or changed ordering.'}
        $sample=Invoke-WebRequest -Uri ($baseUri+'/download?file='+(Page-Token '大目录/entry-0500.txt')) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
        if($sample.StatusCode -ne 200 -or $sample.RawContentLength -ne 0){throw 'Paged file identifier did not download its original file.'}
        $pages
    }
    if($AfterRestart){
        $proof=$facts.storagePage;$pages=@(Page-All);$identity=Secure-Status
        $proof.restartChecks+=,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter;pages=$pages}
        $proof.status='PASS';return
    }
    $facts.storagePage=[ordered]@{status='RUNNING';restartChecks=@()}
    $proof=$facts.storagePage
    $proof.anonymous=[int](Page-Read ('?directory='+$directory) -Anonymous).StatusCode
    $created=Invoke-WebRequest -Uri ($baseUri+'/directories?directory='+$directory) -Method POST -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
    if($created.StatusCode -ne 201){throw 'Large-directory fixture could not create its folder.'}
    for($i=0;$i -lt 1000;$i++){
        $name='大目录/entry-{0:d4}.txt' -f $i
        $uploaded=Invoke-WebRequest -Uri ($baseUri+'/upload?file='+(Page-Token $name)) -Method POST -ContentType application/octet-stream -Body ([byte[]]::new(0)) -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        if($uploaded.StatusCode -ne 201){throw ('Large-directory fixture upload failed: '+$uploaded.Content)}
    }
    $old=Invoke-WebRequest -Uri ($baseUri+'?directory='+$directory) -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    $proof.legacyLimit=[int]$old.StatusCode
    $proof.pages=@(Page-All)
    $cursor=$proof.pages[0].nextCursor
    $proof.wrongDirectory=[int](Page-Read ('?cursor='+$cursor)).StatusCode
    $proof.invalidCursor=[int](Page-Read ('?directory='+$directory+'&cursor=bad')).StatusCode
    $proof.unknownQuery=[int](Page-Read ('?directory='+$directory+'&path=outside')).StatusCode
    $proof.duplicateDirectory=[int](Page-Read ('?directory='+$directory+'&directory='+$directory)).StatusCode
    if($proof.anonymous -ne 401 -or $proof.legacyLimit -ne 409 -or $proof.wrongDirectory -ne 400 -or $proof.invalidCursor -ne 400 -or $proof.unknownQuery -ne 400 -or $proof.duplicateDirectory -ne 400){throw 'Paged directory admission or cursor binding differs.'}
    Secure-Gateway
    $proof.filesEnumerated=1000
}
