function New-ImageStorageFilesystemFixture {
    $source=(Resolve-Path -LiteralPath $FilesystemSample).Path
    if((Get-Item -LiteralPath $source).Length -ne 16MB){throw 'The ext4 sample must be exactly 16 MiB.'}
    $sampleSha=Digest $source
    $path=Join-Path $case 'external-filesystem-preview.img'
    $partitions=@(@{number=1;start=2048;sectors=32768},@{number=2;start=36864;sectors=16384},@{number=3;start=57344;sectors=4096})
    $mbr=[byte[]]::new(512)
    foreach($part in $partitions){
        $offset=446+16*($part.number-1)
        $mbr[$offset+4]=0x83
        [BitConverter]::GetBytes([uint32]$part.start).CopyTo($mbr,$offset+8)
        [BitConverter]::GetBytes([uint32]$part.sectors).CopyTo($mbr,$offset+12)
    }
    $mbr[510]=0x55
    $mbr[511]=0xaa
    $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $inputStream=[IO.File]::OpenRead($source)
    try {
        $stream.SetLength(32MB)
        $stream.Write($mbr,0,$mbr.Length)
        $stream.Position=1MB
        $inputStream.CopyTo($stream,65536)
        $inputStream.Position=1024
        $raw=[byte[]]::new(1024)
        $inputStream.ReadExactly($raw)
        if($raw[56] -ne 0x53 -or $raw[57] -ne 0xef){throw 'The host ext sample has no ext superblock.'}
        # Copy valid filesystem metadata into a much smaller partition.
        $stream.Position=28MB+1024
        $stream.Write($raw,0,$raw.Length)
        $stream.Flush($true)
    } finally {
        $inputStream.Dispose()
        $stream.Dispose()
    }
    $facts.storageFilesystem=[ordered]@{
        status='RUNNING';path=$path;sampleSha256=$sampleSha;spareBefore=(Digest $path);checks=@()
    }
    $path
}

function Test-ImageStorageFilesystem([ValidateSet('initial','restart','upgrade')][string]$Stage) {
    $proof=$facts.storageFilesystem
    $origin="http://127.0.0.1:$httpPort"
    $route="$origin/api/v1/storage/disks/filesystem"
    $session=$script:secureSession
    $inventory=(Invoke-WebRequest -Uri "$origin/api/v1/storage/disks" -WebSession $session -TimeoutSec 10).Content|ConvertFrom-Json
    $spare=@($inventory.disks|Where-Object {$_.capacityBytes -eq 32MB -and !$_.systemDisk -and !$_.removable})
    if(!$inventory.complete -or $spare.Count -ne 1 -or $spare[0].partitions.Count -ne 3 -or !$spare[0].readOnly -or $spare[0].mounted){throw 'The read-only external filesystem fixture is not identified.'}
    $parts=$spare[0].partitions
    $system=@($inventory.disks|Where-Object systemDisk)
    function Read-Filesystem([string]$Id,[switch]$Anonymous) {
        $args=@{Uri="$($route)?partition=$([Uri]::EscapeDataString($Id))";TimeoutSec=10;SkipHttpErrorCheck=$true}
        if(!$Anonymous){$args.WebSession=$session}
        Invoke-WebRequest @args
    }
    if($Stage -ceq 'initial'){
        $proof.anonymous=[int](Read-Filesystem $parts[0].id -Anonymous).StatusCode
        $proof.system=[int](Read-Filesystem $system[0].partitions[0].id).StatusCode
        $proof.invalid=[int](Read-Filesystem '/dev/vdb1').StatusCode
        $proof.query=[int](Read-Filesystem ($parts[0].id+'&extra=1')).StatusCode
        $proof.absent=[int](Read-Filesystem '4294967295:4294967295').StatusCode
        if($proof.anonymous -ne 401 -or $proof.system -ne 409 -or $proof.invalid -ne 400 -or $proof.query -ne 400 -or $proof.absent -ne 404){throw 'Filesystem preview authorization or protected partition guards differ.'}
    }
    $ext=Read-Filesystem $parts[0].id
    $unknown=Read-Filesystem $parts[1].id
    $invalid=Read-Filesystem $parts[2].id
    $value=$ext.Content|ConvertFrom-Json
    $blank=$unknown.Content|ConvertFrom-Json
    if($ext.StatusCode -ne 200 -or $value.schemaVersion -ne 1 -or $value.format -cne 'ext4' -or $value.partitionBytes -ne 16MB -or
        $value.filesystem.capacityBytes -ne 16MB -or $value.filesystem.blockBytes -ne 4096 -or !$value.filesystem.cleanFlag -or $value.filesystem.journalReplayRequired -or
        $unknown.StatusCode -ne 200 -or $blank.format -cne 'unrecognized' -or $null -ne $blank.filesystem -or
        $invalid.StatusCode -ne 422 -or ($invalid.Content|ConvertFrom-Json).error -cne 'storage_filesystem_geometry_invalid'){
        throw ('Filesystem metadata differs. '+$ext.Content+' '+$unknown.Content+' '+$invalid.Content)
    }
    $proof.checks+=,@{stage=$Stage;ext4=$value;unrecognized=$blank;invalidStatus=[int]$invalid.StatusCode}
    if($Stage -ceq 'upgrade'){$proof.status='PASS'}
    Secure-Gateway
}
