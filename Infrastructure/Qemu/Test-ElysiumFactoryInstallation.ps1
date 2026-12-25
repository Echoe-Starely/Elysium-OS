[CmdletBinding()]
param([Parameter(Mandatory)][string]$ImageManifest,[Parameter(Mandatory)][string]$OutputDirectory,[switch]$AllowTestImage)
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
$budget=Assert-QemuArtifactBudget -ProjectRoot $project
$nested=Assert-QemuArtifactBudget -ProjectRoot (Join-Path $project '.tmp/service-release-runtime-220/third-full-attempt/view')
if($budget.AllocatedBytes+$nested.AllocatedBytes -gt $budget.MaximumEvidenceBytes){throw 'Combined QEMU evidence requires cleanup.'}
$output=[IO.Path]::GetFullPath($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory))
if(!$output.StartsWith(($project+'\.tmp\'),[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'A new output directory under the workspace .tmp is required.'}
$parent=Get-Item -LiteralPath (Split-Path -Parent $output)
while($parent){
    if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Output path cannot contain links.'}
    $parent=$parent.Parent
}
$null=[IO.Directory]::CreateDirectory($output)
$installer=Join-Path $project 'platform/installer/Install-ElysiumFactory.ps1'
$manifestPath=(Resolve-Path -LiteralPath $ImageManifest).ProviderPath
$manifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
$sourcePath=Join-Path (Split-Path -Parent $manifestPath) $manifest.image.filename
$facts=[ordered]@{status='RUNNING';sourceSha256=$manifest.image.sha256;refusals=@();physicalDiskWritten=$false}
$invalidManifest=Join-Path (Split-Path -Parent $manifestPath) 'installer-negative-manifest.json'
function Refuses([string]$Name,[scriptblock]$Action,[string]$Reason){
    $refused=$false
    try{& $Action|Out-Null}catch{if($_.ToString() -notlike ('*'+$Reason+'*')){throw};$refused=$true}
    if(!$refused){throw "An invalid installation was accepted: $Name"}
    $facts.refusals+=,$Name
}
try{
    $facts.inspected=& $installer -ImageManifest $manifestPath -AllowDevelopment
    if($facts.inspected.status -cne 'VERIFIED' -or !$facts.inspected.readOnly){throw 'Read-only inspection failed.'}
    Refuses 'development-opt-in' {& $installer -ImageManifest $manifestPath} 'explicit development image opt-in'
    $badTarget=Join-Path $output 'must-not-exist.img'
    Refuses 'small-target' {& $installer -ImageManifest $manifestPath -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $badTarget -TargetBytes ($manifest.image.bytes-512) -Confirm:$false} 'Target must fit'
    Refuses 'unaligned-target' {& $installer -ImageManifest $manifestPath -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $badTarget -TargetBytes ($manifest.image.bytes+1) -Confirm:$false} 'Target must fit'
    Refuses 'overlapping-backup-relocation' {& $installer -ImageManifest $manifestPath -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $badTarget -TargetBytes ($manifest.image.bytes+512) -Confirm:$false} 'Target must fit'
    if(Test-Path -LiteralPath $badTarget){throw 'Preflight failure created its destination.'}
    $existing=Join-Path $output 'existing-canary.txt'
    [IO.File]::WriteAllText($existing,'preserve-existing-target')
    Refuses 'existing-target' {& $installer -ImageManifest $manifestPath -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $existing -TargetBytes 4GB -Confirm:$false} 'must be a new file'
    if([IO.File]::ReadAllText($existing) -cne 'preserve-existing-target'){throw 'An existing target changed.'}
    $null=& $installer -ImageManifest $manifestPath -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $badTarget -TargetBytes 4GB -WhatIf
    if(Test-Path -LiteralPath $badTarget){throw 'WhatIf created its destination.'}
    if($manifest.PSObject.Properties.Name -contains 'fixtureAccess'){
        Refuses 'fixture-disk-list' {& $installer -ImageManifest $manifestPath -AllowDevelopment -ListDisks} 'cannot be installed to a physical disk'
        Refuses 'fixture-physical-target' {& $installer -ImageManifest $manifestPath -AllowDevelopment -DiskNumber 0 -ExpectedSerialNumber 'not-a-device' -ExpectedDiskBytes 4GB -Install -Confirm:$false} 'cannot be installed to a physical disk'
    }elseif(!(Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT')){
        Refuses 'ordinary-windows-disk-list' {& $installer -ImageManifest $manifestPath -AllowDevelopment -ListDisks} 'requires Windows PE'
        Refuses 'ordinary-windows-physical-target' {& $installer -ImageManifest $manifestPath -AllowDevelopment -DiskNumber 0 -ExpectedSerialNumber 'not-a-device' -ExpectedDiskBytes 4GB -Install -Confirm:$false} 'requires Windows PE'
    }
    if(Test-Path -LiteralPath $invalidManifest){throw 'The temporary negative manifest already exists.'}
    $invalid=($manifest|ConvertTo-Json -Depth 16)|ConvertFrom-Json
    $invalid.image.sha256='0'*64
    [IO.File]::WriteAllText($invalidManifest,($invalid|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
    Copy-Item -LiteralPath $invalidManifest -Destination (Join-Path $output 'negative-manifest.json')
    try{Refuses 'wrong-image-hash' {& $installer -ImageManifest $invalidManifest -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $badTarget -TargetBytes 4GB -Confirm:$false} 'hash differs'}finally{Remove-Item -LiteralPath $invalidManifest}
    if(Test-Path -LiteralPath $badTarget){throw 'A rejected manifest created its destination.'}
    Add-Type -Path (Join-Path $PSScriptRoot 'fixtures/factory-image-read-faults.cs')
    $source=[IO.File]::OpenRead($sourcePath)
    try{
        foreach($fault in @(@{name='primary-header-crc';at=528L},@{name='backup-header-crc';at=($source.Length-496)},@{name='partition-array-crc';at=1024L},@{name='protective-mbr';at=450L})){
            $view=[Elysium.Installation.Tests.ReadFault]::new($source,$fault.at,$source.Length)
            Refuses $fault.name {[Elysium.Installation.FactoryImage]::ReadLayout($view,$source.Length)} $(if($fault.name -eq 'protective-mbr'){'Protective MBR'}elseif($fault.name -eq 'partition-array-crc'){'entry checksum'}else{'header checksum'})
        }
        $view=[Elysium.Installation.Tests.ReadFault]::new($source,-1,($source.Length-512))
        Refuses 'truncated-backup-header' {[Elysium.Installation.FactoryImage]::ReadLayout($view,$source.Length)} 'Truncated image'
    }finally{$source.Dispose()}
    $target=Join-Path $output $manifest.image.filename
    $facts.installed=& $installer -ImageManifest $manifestPath -AllowDevelopment -AllowTestImage:$AllowTestImage -TargetImage $target -TargetBytes 4GB -Confirm:$false
    $data = $manifest.layout.partitions.data
    $growthEnabled = $manifest.layout.dataGrowth -eq $true
    $sectorCount = 4GB / 512
    $expandedEnd = [uint64]([Math]::Floor(($sectorCount - 33) / 2048) * 2048)
    $initialDataBytes = [uint64]$data.sectors * 512
    $expectedDataBytes = $initialDataBytes
    if($growthEnabled) {
        $expectedDataBytes = [Math]::Max($initialDataBytes, ($expandedEnd - [uint64]$data.startSector) * 512)
    }
    $shouldExpand = $expectedDataBytes -gt $initialDataBytes
    if($facts.installed.status -cne 'INSTALLED' -or !$facts.installed.imageReadbackVerified -or !$facts.installed.gptCopiesVerified -or
        $facts.installed.backupHeaderSector -ne ($sectorCount - 1) -or
        $facts.installed.dataPartitionBytes -ne $expectedDataBytes -or
        $facts.installed.dataPartitionExpanded -ne $shouldExpand -or
        $facts.installed.dataFilesystemGrowthRequired -ne $shouldExpand) {
        throw 'Installation receipt differs from the expected GPT and Data geometry.'
    }
    $facts.installedSha256=(Get-FileHash -LiteralPath $target).Hash.ToLowerInvariant()
    $manifest.image.sha256=$facts.installedSha256;$manifest.image.bytes=4GB
    $manifest|Add-Member -NotePropertyName installation -NotePropertyValue ([ordered]@{
        method='Windows file target using the PE-compatible installer'
        sourceImageSha256=$facts.sourceSha256
        gptRelocated=$true
        physicalDiskWritten=$false
        initialDataPartitionBytes=$initialDataBytes
        dataPartitionExpanded=$shouldExpand
        dataPartitionBytes=$expectedDataBytes
        dataFilesystemGrowthRequired=$shouldExpand
    })
    $manifest|ConvertTo-Json -Depth 16|Set-Content -LiteralPath (Join-Path $output 'image.json') -Encoding utf8NoBOM
    if((Get-FileHash -LiteralPath $sourcePath).Hash.ToLowerInvariant() -cne $facts.sourceSha256){throw 'The factory source changed.'}
    $facts.status='PASS'
}catch{
    $facts.status='FAILED';$facts.error=($_|Out-String).Trim()
    throw
}finally{
    $facts|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $output 'result.json') -Encoding utf8NoBOM
}
$output
