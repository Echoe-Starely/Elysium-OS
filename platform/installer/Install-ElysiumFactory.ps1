#requires -Version 5.1
[CmdletBinding(SupportsShouldProcess=$true,ConfirmImpact='High',DefaultParameterSetName='Inspect')]
param(
    [Parameter(Mandatory)][string]$ImageManifest,
    [Parameter(Mandatory,ParameterSetName='File')][string]$TargetImage,
    [Parameter(Mandatory,ParameterSetName='File')][UInt64]$TargetBytes,
    [Parameter(ParameterSetName='File')][switch]$AllowTestImage,
    [Parameter(Mandatory,ParameterSetName='List')][switch]$ListDisks,
    [Parameter(Mandatory,ParameterSetName='Disk')][ValidateRange(0,1024)][int]$DiskNumber,
    [Parameter(Mandatory,ParameterSetName='Disk')][string]$ExpectedSerialNumber,
    [Parameter(Mandatory,ParameterSetName='Disk')][UInt64]$ExpectedDiskBytes,
    [Parameter(ParameterSetName='Disk')][switch]$Install,
    [ValidateRange(0,32768)][int]$SystemMiB = 0,
    [ValidateRange(0,16777216)][long]$ApplicationMiB = 0,
    [switch]$FillData,
    [switch]$AllowDevelopment
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2

function Assert-PlainPath([string]$Path){
    $item=Get-Item -LiteralPath $Path -Force
    while($item){
        if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Installation paths cannot contain links.'}
        $item=if($item -is [IO.DirectoryInfo]){$item.Parent}else{$item.Directory}
    }
}

function Read-ImageDiskNumber {
    if(!(Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\MiniNT')){throw 'Physical installation requires Windows PE.'}
    if(![Environment]::Is64BitProcess){throw 'The installer requires x64 PowerShell.'}
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    if(!([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Windows PE administrator access is required.'}
    if(!(Get-Command Get-Disk -ErrorAction SilentlyContinue) -or !(Get-Command Get-Partition -ErrorAction SilentlyContinue)){throw 'Windows PE StorageWMI is required.'}
    $drive=[IO.Path]::GetPathRoot($sourcePath)
    if($drive -notmatch '^[A-Za-z]:\\$'){throw 'The image must be on a local drive separate from the target disk.'}
    $sourcePartition=@(Get-Partition -DriveLetter $drive.Substring(0,1))
    if($sourcePartition.Count -ne 1){throw 'The image must be on a local drive separate from the target disk.'}
    [int]$sourcePartition[0].DiskNumber
}

function Assert-TargetDisk($Disk,[int]$SourceDiskNumber,[long]$ImageBytes){
    if($Disk.Number -eq $SourceDiskNumber){throw 'The source image cannot be stored on the target disk.'}
    if($Disk.IsBoot -or $Disk.IsSystem -or $Disk.IsReadOnly -or $Disk.LogicalSectorSize -ne 512){throw 'The target is protected or has an unsupported sector format.'}
    if($Disk.BusType -notin @('SATA','ATA','NVMe','RAID')){throw 'Only internal SATA, ATA, NVMe or RAID target disks are supported.'}
    if([string]::IsNullOrWhiteSpace([string]$Disk.SerialNumber)){throw 'The target disk lacks a usable serial number.'}
    [Elysium.Installation.FactoryImage]::ValidateCapacity($ImageBytes,[long]$Disk.Size)
}

function Read-TargetDisk {
    $sourceNumber=Read-ImageDiskNumber
    $disk=Get-Disk -Number $DiskNumber
    Assert-TargetDisk $disk $sourceNumber $imageBytes
    if(!$ExpectedSerialNumber.Trim() -or $disk.SerialNumber.Trim() -cne $ExpectedSerialNumber.Trim() -or $disk.Size -ne $ExpectedDiskBytes){throw 'Target disk identity or capacity changed.'}
    $disk
}

function Get-InstallAllocation([long]$Capacity) {
    if (!$configurable) {
        if ($SystemMiB -or $ApplicationMiB -or $FillData) { throw 'This factory image does not support custom allocation.' }
        return
    }
    if ($SystemMiB % $layout.RootCount) { throw 'Total system MiB must divide evenly between the system partitions.' }
    $sizes = [Elysium.Installation.FactoryImage]::PlanAllocation($Capacity,
        [long]($layout.Sectors[1] / 2048), [long]($layout.Sectors[$layout.DataIndex] / 2048),
        [long]($SystemMiB / $layout.RootCount), $ApplicationMiB, [bool]$FillData, $layout.RootCount)
    $installedLayout = $manifest.layout | ConvertTo-Json -Depth 8 -Compress | ConvertFrom-Json
    $parts = $installedLayout.partitions
    $start = $layout.Starts[1]
    foreach ($name in $rootNames) {
        $parts.$name.startSector = $start
        $parts.$name.sectors = $sizes[0] * 2048
        $start += $parts.$name.sectors
    }
    $parts.data.startSector = $start
    $parts.data.sectors = $sizes[1] * 2048
    [PSCustomObject]@{
        slotMiB=$sizes[0]; applicationMiB=$sizes[1]; reservedMiB=$sizes[2]
        layout=$installedLayout
    }
}

$manifestPath=(Resolve-Path -LiteralPath $ImageManifest).ProviderPath
Assert-PlainPath $manifestPath
if((Get-Item -LiteralPath $manifestPath).Length -gt 65536){throw 'Image manifest is too large.'}
$manifest=Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8|ConvertFrom-Json
if($manifest.schemaVersion -ne 1 -or $manifest.status -cne 'BUILT' -or $manifest.development -ne $true -or !$AllowDevelopment){throw 'This development installer requires an explicit development image opt-in.'}
$rootNames = @('A', 'B')
$imageName = 'elysium-os-x86-64-uefi-ab-development.img'
$bootMetadata = 'split-env-v1'
if ($manifest.layout.layout -ceq 'elysium-single-v1-development') {
    $rootNames = @('system')
    $imageName = 'elysium-os-x86-64-uefi-single-development.img'
    $bootMetadata = 'single-root-v1'
} elseif ($manifest.layout.layout -cne 'elysium-ab-v1-development') { throw 'Unknown factory disk layout.' }
if($manifest.layout.bootMetadata -cne $bootMetadata -or $manifest.image.filename -cne $imageName -or $manifest.image.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
    ($manifest.PSObject.Properties.Name -contains 'onlineOnly' -and $manifest.onlineOnly)){throw 'Unsupported factory image manifest.'}
if([string]$manifest.image.bytes -cnotmatch '^[1-9][0-9]{0,13}$'){throw 'Invalid raw image byte count.'}
$imageBytes=[long]$manifest.image.bytes
$compressed=($manifest.PSObject.Properties.Name -contains 'compressedImage')
$sourceImage=$manifest.image
if($compressed){
    $sourceImage=$manifest.compressedImage
    if($sourceImage.filename -cne ($imageName + '.gz') -or $sourceImage.format -cne 'gzip' -or $sourceImage.sha256 -cnotmatch '^[0-9a-f]{64}$' -or [string]$sourceImage.bytes -cnotmatch '^[1-9][0-9]{0,13}$'){
        throw 'Unsupported compressed factory image manifest.'
    }
}
if($manifest.PSObject.Properties.Name -contains 'fixtureAccess'){
    if($PSCmdlet.ParameterSetName -in @('Disk','List')){throw 'Fixture access images cannot be installed to a physical disk.'}
    if($PSCmdlet.ParameterSetName -eq 'File' -and !$AllowTestImage){throw 'Fixture image files require explicit test-image opt-in.'}
}
if($PSCmdlet.ParameterSetName -in @('Disk','List') -and (
    !($manifest.PSObject.Properties.Name -contains 'configurationSchema') -or $manifest.configurationSchema -ne 2 -or
    !($manifest.PSObject.Properties.Name -contains 'sshDefault') -or $manifest.sshDefault -cne 'disabled')){
    throw 'Physical installation requires the secure default-off SSH image baseline.'
}
$sourcePath=Join-Path (Split-Path -Parent $manifestPath) $sourceImage.filename
Assert-PlainPath $sourcePath
if(!('Elysium.Installation.FactoryImage' -as [type])){Add-Type -Path (Join-Path $PSScriptRoot 'FactoryImage.cs')}
$source=[IO.FileStream]::new($sourcePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
$target=$null
try{
    if($source.Length -ne $sourceImage.bytes){throw 'Factory image length differs from the manifest.'}
    if($compressed){
        $layout=[Elysium.Installation.FactoryImage]::ReadCompressedLayout($source,$imageBytes,$manifest.image.sha256,[long]$sourceImage.bytes,$sourceImage.sha256)
    }else{
        $layout=[Elysium.Installation.FactoryImage]::ReadLayout($source,$imageBytes)
        if([Elysium.Installation.FactoryImage]::HashPrefix($source,$imageBytes) -cne $manifest.image.sha256){throw 'Factory image hash differs from the manifest.'}
    }
    if($layout.DiskGuid -cne $manifest.layout.diskGuid){throw 'Factory disk identity differs from its manifest.'}
    $names = @('efi') + $rootNames + 'data'
    if ($layout.RootCount -ne $rootNames.Count -or $names.Count -ne @($manifest.layout.partitions.PSObject.Properties).Count) { throw 'Factory partition count differs from its manifest.' }
    for($index=0;$index -lt $names.Count;$index++){
        $part=$manifest.layout.partitions.($names[$index])
        if($layout.PartitionGuids[$index] -cne $part.partuuid -or $layout.Starts[$index] -ne $part.startSector -or $layout.Sectors[$index] -ne $part.sectors){throw 'Factory partition differs from its manifest.'}
    }
    $configurable = $manifest.PSObject.Properties.Name -contains 'installLayout'
    if ($configurable) {
        if ($manifest.installLayout.schemaVersion -ne 1 -or !$manifest.layout.dataGrowth -or
            $manifest.installLayout.sourceBlockSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Unsupported factory allocation metadata.' }
        $originalBlock = [Elysium.Installation.FactoryImage]::LayoutBlock(($manifest.layout | ConvertTo-Json -Depth 8 -Compress))
        $hash = [Security.Cryptography.SHA256]::Create()
        try { $blockHash = [BitConverter]::ToString($hash.ComputeHash($originalBlock)).Replace('-','').ToLowerInvariant() } finally { $hash.Dispose() }
        if ($blockHash -cne $manifest.installLayout.sourceBlockSha256) { throw 'Factory allocation layout metadata differs.' }
        $offsets = [long[]]@(foreach ($name in $rootNames) { $manifest.installLayout.rootFileOffsets.$name })
        for ($index=0; $index -lt $layout.RootCount; $index++) {
            if ($offsets[$index] -lt 4096 -or $offsets[$index] % 4096 -or
                $offsets[$index] -gt [long]$layout.Sectors[$index+1] * 512 - 4096) { throw 'Invalid factory allocation block offset.' }
        }
    }
    $result=[ordered]@{schemaVersion=1;status='VERIFIED';development=$true;readOnly=$true;imageSha256=$manifest.image.sha256;imageBytes=$imageBytes;sourceBytes=$source.Length;sourceFormat=$(if($compressed){'gzip'}else{'raw'});diskGuid=$layout.DiskGuid;dataBytes=([UInt64]$layout.Sectors[$layout.DataIndex]*512);dataExpanded=$false;partitions=$manifest.layout.partitions}
    $result.configurableInstall = $configurable
    if($PSCmdlet.ParameterSetName -eq 'Inspect'){return [PSCustomObject]$result}
    if($PSCmdlet.ParameterSetName -eq 'List'){
        $sourceNumber=Read-ImageDiskNumber
        $result.disks=@(foreach($disk in (Get-Disk | Sort-Object Number)){
            try { Assert-TargetDisk $disk $sourceNumber $imageBytes } catch { continue }
            # A Linux install can occupy the disk without exposing any Windows drive letters.
            $letters=@(Get-Partition -DiskNumber $disk.Number -ErrorAction Ignore |
                Where-Object { [string]$_.DriveLetter -match '^[A-Za-z]$' } |
                ForEach-Object { ([string]$_.DriveLetter).ToUpperInvariant() + ':' } | Sort-Object -Unique)
            [PSCustomObject]@{number=[int]$disk.Number;model=[string]$disk.FriendlyName;serialNumber=$disk.SerialNumber.Trim();bytes=[UInt64]$disk.Size;busType=[string]$disk.BusType;driveLetters=$letters}
        })
        return [PSCustomObject]$result
    }
    if($PSCmdlet.ParameterSetName -eq 'Disk'){
        $disk=Read-TargetDisk
        $allocation = Get-InstallAllocation ([long]$disk.Size)
        if ($allocation) { $result.allocation = $allocation }
        $result.target=[ordered]@{kind='physicalDisk';number=$DiskNumber;serialNumber=$disk.SerialNumber.Trim();bytes=$disk.Size;logicalSectorBytes=$disk.LogicalSectorSize}
        if(!$Install){$result.status='PLANNED';return [PSCustomObject]$result}
        if(!$PSCmdlet.ShouldProcess("PhysicalDrive$DiskNumber / $($disk.SerialNumber.Trim()) / $($disk.Size) bytes",'Erase the target partition table and install the factory system')){return [PSCustomObject]$result}
        $disk=Read-TargetDisk
        Set-Disk -Number $DiskNumber -IsOffline $true
        $disk=Read-TargetDisk
        if(!$disk.IsOffline){throw 'The installation disk did not become offline.'}
        $target=[IO.FileStream]::new("\\.\PhysicalDrive$DiskNumber",[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        $capacity=[long]$disk.Size
    }else{
        $targetPath=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetImage)
        $leaf=[IO.Path]::GetFileName($targetPath)
        if($targetPath -notmatch '^[A-Za-z]:\\' -or $leaf.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0){throw 'The target image must be an ordinary local file path.'}
        $parent=Split-Path -Parent $targetPath
        Assert-PlainPath $parent
        if(Test-Path -LiteralPath $targetPath){throw 'The target image must be a new file.'}
        [Elysium.Installation.FactoryImage]::ValidateCapacity($imageBytes,[long]$TargetBytes)
        $allocation = Get-InstallAllocation ([long]$TargetBytes)
        if ($allocation) { $result.allocation = $allocation }
        $volume=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($targetPath))
        # A new sparse file allocates at most the raw source and GPT metadata.
        if($volume.AvailableFreeSpace -lt ($imageBytes+64MB)){throw 'Insufficient space for the installation image.'}
        $result.target=[ordered]@{kind='imageFile';path=$targetPath;bytes=$TargetBytes;logicalSectorBytes=512}
        if(!$PSCmdlet.ShouldProcess($targetPath,'Create an installed factory disk image')){return [PSCustomObject]$result}
        $target=[IO.FileStream]::new($targetPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        $capacity=[long]$TargetBytes
    }
    $growData=($manifest.layout.PSObject.Properties.Name -contains 'dataGrowth') -and $manifest.layout.dataGrowth -eq $true
    if ($configurable) {
        $block = [Elysium.Installation.FactoryImage]::LayoutBlock(($allocation.layout | ConvertTo-Json -Depth 8 -Compress))
        $installed = [Elysium.Installation.FactoryImage]::InstallAllocated($source, $target, $layout, $capacity,
            $manifest.image.sha256, $compressed, ($PSCmdlet.ParameterSetName -eq 'File'), $allocation.slotMiB,
            $allocation.applicationMiB, $offsets, $originalBlock, $block)
        $result.partitions = $allocation.layout.partitions
    } elseif($PSCmdlet.ParameterSetName -eq 'File'){
        if($compressed){$installed=[Elysium.Installation.FactoryImage]::InstallCompressedSparseFile($source,$target,$layout,$capacity,$manifest.image.sha256,$growData)}
        else{$installed=[Elysium.Installation.FactoryImage]::InstallSparseFile($source,$target,$layout,$capacity,$manifest.image.sha256,$growData)}
    }else{
        if($compressed){$installed=[Elysium.Installation.FactoryImage]::InstallCompressed($source,$target,$layout,$capacity,$manifest.image.sha256,$growData)}
        else{$installed=[Elysium.Installation.FactoryImage]::Install($source,$target,$layout,$capacity,$manifest.image.sha256,$growData)}
    }
    $result.status='INSTALLED';$result.readOnly=$false
    $result.backupHeaderSector=([long]($capacity/512)-1)
    $result.imageReadbackVerified=$true;$result.gptCopiesVerified=$true
    $result.dataPartitionExpanded=$installed.Sectors[$installed.DataIndex] -gt $layout.Sectors[$layout.DataIndex]
    $result.dataPartitionBytes=$installed.Sectors[$installed.DataIndex]*512
    $result.dataFilesystemGrowthRequired=$result.dataPartitionExpanded
    $result.unallocatedBytes=([UInt64]($capacity/512-33)-($installed.Starts[$installed.DataIndex]+$installed.Sectors[$installed.DataIndex]))*512
    [PSCustomObject]$result
}finally{
    if($target){$target.Dispose()}
    $source.Dispose()
}
