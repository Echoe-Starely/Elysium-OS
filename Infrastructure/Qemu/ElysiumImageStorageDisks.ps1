function New-ImageStorageDiskFixture {
    $path=Join-Path $case 'unmounted-storage-fixture.img'
    $capacity=32MB
    $mbr=[byte[]]::new(512)
    $mbr[450]=0x83
    [BitConverter]::GetBytes([uint32]2048).CopyTo($mbr,454)
    [BitConverter]::GetBytes([uint32]16384).CopyTo($mbr,458)
    $mbr[510]=0x55
    $mbr[511]=0xaa
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try {
        $stream.SetLength($capacity)
        $stream.Write($mbr,0,$mbr.Length)
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    $facts.storageDisks=[ordered]@{status='RUNNING';path=$path;spareBefore=(Digest $path);checks=@()}
    $path
}

function Test-ImageStorageDisks([ValidateSet('initial','restart','upgrade')][string]$Stage) {
    $proof=$facts.storageDisks
    $base="http://127.0.0.1:$httpPort/api/v1/storage/disks"
    $session=$script:secureSession
    if($Stage -eq 'initial'){
        $proof.anonymous=[int](Invoke-WebRequest -Uri $base -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        $proof.writeMethod=[int](Invoke-WebRequest -Uri $base -Method POST -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        $proof.query=[int](Invoke-WebRequest -Uri "$($base)?path=ignored" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        if($proof.anonymous -ne 401 -or $proof.writeMethod -ne 405 -or $proof.query -ne 400){throw 'Disk inventory authorization or read-only method gates differ.'}
    }
    $reply=Invoke-WebRequest -Uri $base -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
    if($reply.StatusCode -ne 200 -or $reply.Content -match '/dev/|/sys/|/mnt/|serial|partuuid'){throw 'Disk inventory was unavailable or disclosed private identifiers.'}
    $record=$reply.Content|ConvertFrom-Json
    $proof.observed=$record
    if($record.schemaVersion -ne 1 -or !$record.complete -or $record.disks.Count -ne 3){throw 'The isolated system and spare disks were not both observed.'}
    $system=@($record.disks|Where-Object systemDisk -eq $true)
    $spare=@($record.disks|Where-Object {$_.systemDisk -eq $false -and !$_.removable})
    $optical=@($record.disks|Where-Object removable -eq $true)
    if($system.Count -ne 1 -or $spare.Count -ne 1){throw 'Disk roles differ.'}
    $system=$system[0]
    $spare=$spare[0]
    if(!$system.mounted -or $system.partitions.Count -ne 4 -or $spare.mounted -or !$spare.readOnly -or
        $spare.capacityBytes -ne 32MB -or $spare.logicalSectorBytes -ne 512 -or $spare.partitions.Count -ne 1 -or
        $spare.partitions[0].mounted -or $spare.partitions[0].role -cne 'other' -or
        $spare.partitions[0].startBytes -ne 1MB -or $spare.partitions[0].capacityBytes -ne 8MB){
        throw 'Disk geometry or the unmounted spare protection differs.'
    }
    $data=@($system.partitions|Where-Object role -CEQ 'data')
    $root=@($system.partitions|Where-Object role -CEQ 'system')
    $expected=if($Stage -ceq 'upgrade'){3}else{2}
    if($root.Count -ne 1 -or $root[0].number -ne $expected -or !$root[0].mounted -or
        $data.Count -ne 1 -or $data[0].number -ne 4 -or !$data[0].mounted -or
        @($system.partitions|Where-Object role -CEQ 'systemReserved').Count -ne 2) {
        throw 'System, Data and reserved partition roles differ.'
    }
    $proof.checks+=,@{stage=$Stage;rootPartition=$root[0].number;snapshot=$record}
    if($Stage -ceq 'upgrade'){$proof.status='PASS'}
}
