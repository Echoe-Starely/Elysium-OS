function Test-ImageStorageExternal([ValidateSet('initial','restart','upgrade')][string]$Stage) {
    if(!$facts.storageExternal){$facts.storageExternal=[ordered]@{status='RUNNING';checks=@()}}
    $proof=$facts.storageExternal
    $origin="http://127.0.0.1:$httpPort"
    $endpoint="$origin/api/v1/storage/disks/files"
    $session=$script:secureSession
    function Read-External([string]$Partition,[string]$Directory,[string]$Cursor,[switch]$Anonymous) {
        $params=@{Uri="$($endpoint)?partition=$([Uri]::EscapeDataString($Partition))";SkipHttpErrorCheck=$true;TimeoutSec=20}
        if($Directory){$params.Uri+="&directory=$Directory"}
        if($Cursor){$params.Uri+="&cursor=$Cursor"}
        if(!$Anonymous){$params.WebSession=$session}
        Invoke-WebRequest @params
    }
    function Read-Disks {
        (Invoke-WebRequest -Uri "$origin/api/v1/storage/disks" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    }
    $inventory=Read-Disks
    $spare=@($inventory.disks|Where-Object {$_.capacityBytes -eq 32MB -and !$_.systemDisk -and !$_.removable})
    if($spare.Count -ne 1 -or $spare[0].partitions.Count -ne 3 -or $spare[0].mounted){throw 'The external read-only disk is not ready for browsing.'}
    $partition=$spare[0].partitions[0].id
    $system=@($inventory.disks|Where-Object systemDisk)
    $first=Read-External $partition
    $initial=$first.Content|ConvertFrom-Json
    if(!$initial.readOnly -or $initial.partitionId -cne $partition){throw 'The external response lost its read-only volume binding.'}
    $page=$initial.page
    if($first.StatusCode -ne 200 -or $page.schemaVersion -ne 1 -or $page.entries.Count -ne 128 -or !$page.nextCursor){throw ('The first external directory page failed. '+$first.Content)}
    $second=Read-External $partition '' $page.nextCursor
    $last=($second.Content|ConvertFrom-Json).page
    if($second.StatusCode -ne 200 -or $last.entries.Count -ne 14 -or $last.nextCursor -or $last.revision -cne $page.revision){throw 'The second external directory page differs.'}
    $names=@($page.entries.name)+@($last.entries.name)
    if($names.Count -ne 142 -or @($names|Select-Object -Unique).Count -ne 142 -or
        'Inbox' -cnotin $names -or 'lost+found' -cnotin $names -or 'outside' -cin $names){throw 'The external listing did not include every supported entry.'}
    for($index=0;$index -lt 140;$index++){
        if(('file-{0:000}.txt' -f $index) -cnotin $names){throw 'An external file was missing from the paged listing.'}
    }
    $inbox=Read-External $partition 'SW5ib3g'
    $child=($inbox.Content|ConvertFrom-Json).page
    if($inbox.StatusCode -ne 200 -or $child.entries.Count -ne 1 -or $child.entries[0].name -cne 'hello.txt' -or $child.entries[0].sizeBytes -ne 16384){throw 'The external child directory was not readable.'}
    $refusals=[ordered]@{
        system=[int](Read-External $system[0].partitions[0].id).StatusCode
        unknownFormat=[int](Read-External $spare[0].partitions[1].id).StatusCode
        invalidGeometry=[int](Read-External $spare[0].partitions[2].id).StatusCode
        blockedLink=[int](Read-External $partition 'b3V0c2lkZQ').StatusCode
        cursorDirectory=[int](Read-External $partition 'SW5ib3g' $page.nextCursor).StatusCode
    }
    if($Stage -ceq 'initial'){
        $proof.anonymous=[int](Read-External $partition -Anonymous).StatusCode
        $proof.invalidQuery=[int](Read-External ($partition+'&extra=1')).StatusCode
        $proof.writeMethod=[int](Invoke-WebRequest -Uri "$($endpoint)?partition=$partition" -WebSession $session -Method POST -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        if($proof.anonymous -ne 401 -or $proof.invalidQuery -ne 400 -or $proof.writeMethod -ne 405){throw 'External file access bypassed authorization or accepted an unsupported method.'}
    }
    if($refusals.system -ne 409 -or $refusals.unknownFormat -ne 409 -or $refusals.invalidGeometry -ne 422 -or
        $refusals.blockedLink -ne 404 -or $refusals.cursorDirectory -ne 400){throw 'External file browsing guards differ.'}
    $after=Read-Disks
    $afterSpare=@($after.disks|Where-Object id -CEQ $spare[0].id)
    if($afterSpare.Count -ne 1 -or $afterSpare[0].mounted -or @($afterSpare[0].partitions|Where-Object mounted).Count){throw 'A private browsing mount leaked into the management namespace.'}
    $native=(Invoke-WebRequest -Uri "$origin/api/v1/storage/files" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    if($native.entries.Count -ne 0){throw 'Read-only browsing unexpectedly created native files.'}
    $proof.checks+=,@{stage=$Stage;firstPage=$page;secondPage=$last;directory=$child;response=$initial;refusals=$refusals;externalMountsVisible=$false}
    if($Stage -ceq 'upgrade'){$proof.status='PASS'}
    Secure-Gateway
}
