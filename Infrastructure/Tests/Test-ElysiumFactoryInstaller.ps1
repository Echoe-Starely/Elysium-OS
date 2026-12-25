#requires -Version 5.1
[CmdletBinding()]
param([string]$OutputDirectory)
$ErrorActionPreference='Stop'
Set-StrictMode -Version 2
$projectRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if(!$OutputDirectory){$OutputDirectory=Join-Path $projectRoot ('.tmp\installer-fixtures-'+[Guid]::NewGuid().ToString('N'))}
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(!$output.StartsWith($projectRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $output)){throw 'Fixture output must be a new directory inside the workspace.'}
New-Item -ItemType Directory -Path $output|Out-Null
$installer=Join-Path $projectRoot 'platform\installer\Install-ElysiumFactory.ps1'
$protected=@(foreach($path in @($installer,(Join-Path $projectRoot 'platform\installer\FactoryImage.cs'),$PSCommandPath)){
    @{path=$path;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
})
Add-Type -Path (Join-Path $projectRoot 'platform\installer\FactoryImage.cs')
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class FactoryInstallerFixture {
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle f, uint c, IntPtr i, uint n, IntPtr o, uint m, out uint r, IntPtr v);
    static void U32(byte[] b, int at, uint n) { Buffer.BlockCopy(BitConverter.GetBytes(n),0,b,at,4); }
    static void U64(byte[] b, int at, ulong n) { Buffer.BlockCopy(BitConverter.GetBytes(n),0,b,at,8); }
    static uint Crc(byte[] b, int n) {
        uint c=0xffffffff;
        for(int i=0;i<n;i++) { c^=b[i]; for(int j=0;j<8;j++) c=(c>>1)^((c&1)!=0 ? 0xedb88320U : 0); }
        return ~c;
    }
    static void Write(FileStream f, long at, byte[] b) { f.Position=at; f.Write(b,0,b.Length); }
    public static void Create(string path, int rootMiB, string fault) {
        ulong root=(ulong)rootMiB*2048, second=root;
        if(fault=="mixed") second-=2048;
        if(fault=="unaligned") root++;
        ulong[] starts={2048,133120,133120+root,133120+root+second};
        ulong[] sizes={131072,root,second,262144};
        // An extra MiB after Data keeps +/-512-byte manifest cases above the
        // public minimum, so they exercise actual decoder length enforcement.
        long length=checked((long)((starts[3]+sizes[3]+2047)/2048+2)*1048576);
        ulong last=(ulong)(length/512-1);
        byte[] entries=new byte[16384], mbr=new byte[512], h=new byte[512];
        string[] names={"Elysium-efi","Elysium-A","Elysium-B","Elysium-data"};
        for(int i=0;i<4;i++) {
            Guid type=new Guid(i==0 ? "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" : "0fc63daf-8483-4772-8e79-3d69d8477de4");
            Buffer.BlockCopy(type.ToByteArray(),0,entries,i*128,16);
            Buffer.BlockCopy(new Guid("00000000-1111-2222-3333-00000000000"+(i+1)).ToByteArray(),0,entries,i*128+16,16);
            U64(entries,i*128+32,starts[i]); U64(entries,i*128+40,starts[i]+sizes[i]-1);
            byte[] name=System.Text.Encoding.Unicode.GetBytes(names[i]); Buffer.BlockCopy(name,0,entries,i*128+56,name.Length);
        }
        mbr[450]=0xee; U32(mbr,454,1); U32(mbr,458,(uint)last); mbr[510]=0x55; mbr[511]=0xaa;
        Buffer.BlockCopy(System.Text.Encoding.ASCII.GetBytes("EFI PART"),0,h,0,8);
        U32(h,8,0x10000); U32(h,12,92); U64(h,24,1); U64(h,32,last); U64(h,40,34); U64(h,48,last-33);
        Buffer.BlockCopy(new Guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee").ToByteArray(),0,h,56,16);
        U64(h,72,2); U32(h,80,128); U32(h,84,128); U32(h,88,Crc(entries,entries.Length)); U32(h,16,Crc(h,92));
        byte[] backup=(byte[])h.Clone(); U64(backup,24,last); U64(backup,32,1); U64(backup,72,last-32); U32(backup,16,0); U32(backup,16,Crc(backup,92));
        if(fault=="crc") h[16]^=1;
        using(FileStream f=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)) {
            uint returned;
            if(!DeviceIoControl(f.SafeFileHandle,0x900c4,IntPtr.Zero,0,IntPtr.Zero,0,out returned,IntPtr.Zero)) throw new IOException("Fixture sparse allocation failed.");
            f.SetLength(length); Write(f,0,mbr); Write(f,512,h); Write(f,1024,entries); Write(f,(long)(last-32)*512,entries); Write(f,(long)last*512,backup);
            // Nonzero bytes outside GPT prove that the installer streams payload bytes.
            Write(f,65L*1048576,new byte[] {0x65,0x6c,0x79,0x73,0x69,0x75,0x6d});
        }
    }
    public static void Compress(string raw, string gzip) {
        using(FileStream input=File.OpenRead(raw))
        using(FileStream output=new FileStream(gzip,FileMode.CreateNew))
        using(GZipStream stream=new GZipStream(output,CompressionMode.Compress)) input.CopyTo(stream);
    }
}
'@
$checks=[Collections.Generic.List[object]]::new()
$disks=[Collections.Generic.List[string]]::new()
function Check([string]$Name,[scriptblock]$Body){
    & $Body
    $checks.Add([PSCustomObject]@{name=$Name;status='PASS'})
}
function Refuse([string]$Name,[scriptblock]$Body,[string]$Reason){
    $errorText=$null
    try{& $Body|Out-Null}catch{$errorText=$_.Exception.ToString()}
    if(!$errorText -or $errorText -notmatch $Reason){throw "Expected refusal $Name / $Reason; actual: $errorText"}
    $checks.Add([PSCustomObject]@{name=$Name;status='PASS';refusal=$Reason})
}
function Layout([string]$Path){
    $stream=[IO.File]::OpenRead($Path)
    try{[Elysium.Installation.FactoryImage]::ReadLayout($stream,$stream.Length)}finally{$stream.Dispose()}
}
function Manifest([string]$Path,$Layout){
    $parts=[ordered]@{};$names=@('efi','A','B','data')
    for($i=0;$i -lt 4;$i++){$parts[$names[$i]]=@{partuuid=$Layout.PartitionGuids[$i];startSector=$Layout.Starts[$i];sectors=$Layout.Sectors[$i]}}
    @{schemaVersion=1;status='BUILT';development=$true;fixtureAccess=@{testOnly=$true};image=@{filename='elysium-os-x86-64-uefi-ab-development.img';bytes=(Get-Item -LiteralPath $Path).Length;sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()};layout=@{layout='elysium-ab-v1-development';bootMetadata='split-env-v1';diskGuid=$Layout.DiskGuid;dataGrowth=$true;partitions=$parts}}
}
function SaveManifest($Manifest,[string]$Path){$Manifest|ConvertTo-Json -Depth 10|Set-Content -LiteralPath $Path -Encoding UTF8}
function GzipRefusal([string]$Name,[string]$Mutation,[string]$Reason){
    $directory=Join-Path $output $Name;New-Item -ItemType Directory -Path $directory|Out-Null
    $bytes=[IO.File]::ReadAllBytes($gzipPath)
    $case=$compressedManifest|ConvertTo-Json -Depth 10|ConvertFrom-Json
    switch($Mutation){
        'gzipsha' {$case.compressedImage.sha256='0'*64}
        'rawsha' {$case.image.sha256='0'*64}
        'crc' {$bytes[$bytes.Length-8]=$bytes[$bytes.Length-8] -bxor 1}
        'isize' {$bytes[$bytes.Length-4]=$bytes[$bytes.Length-4] -bxor 1}
        'truncated' {$bytes=$bytes[0..($bytes.Length-13)]}
        'deflate-truncated' {$bytes=[byte[]]($bytes[0..($bytes.Length-10)]+$bytes[($bytes.Length-8)..($bytes.Length-1)])}
        'trailing' {$bytes=[byte[]]($bytes+[byte[]](1,2,3,4,5,6,7,8))}
        'concatenated' {$bytes=[byte[]]($bytes+[byte[]](31,139,8,0,0,0,0,0,0,3,3,0,0,0,0,0,0,0,0,0))}
        'long' {$case.image.bytes=[long]$case.image.bytes+512}
        'short' {$case.image.bytes=[long]$case.image.bytes-512}
        'bytes' {$case.compressedImage.bytes=[long]$case.compressedImage.bytes+1}
    }
    $path=Join-Path $directory $case.compressedImage.filename
    [IO.File]::WriteAllBytes($path,[byte[]]$bytes)
    if($Mutation -ne 'bytes'){$case.compressedImage.bytes=(Get-Item -LiteralPath $path).Length}
    if($Mutation -ne 'gzipsha'){$case.compressedImage.sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
    $manifestPath=Join-Path $directory 'image.json';SaveManifest $case $manifestPath
    $targetPath=Join-Path $directory 'must-not-exist.img'
    Refuse $Name {& $installer -ImageManifest $manifestPath -TargetImage $targetPath -TargetBytes 8GB -AllowDevelopment -AllowTestImage -Confirm:$false} $Reason
    if(Test-Path -LiteralPath $targetPath){throw "Rejected gzip created a target: $Name"}
}
$receipt=[ordered]@{schemaVersion=1;status='RUNNING';runtime=[Environment]::Version.ToString();physicalDeviceChanged=$false;checks=$checks}
try{
    $rawDirectory=Join-Path $output 'raw';$gzipDirectory=Join-Path $output 'gzip'
    New-Item -ItemType Directory -Path $rawDirectory,$gzipDirectory|Out-Null
    $rawPath=Join-Path $rawDirectory 'elysium-os-x86-64-uefi-ab-development.img';$disks.Add($rawPath)
    [FactoryInstallerFixture]::Create($rawPath,512,'')
    $legacy=Layout $rawPath
    Check 'legacy-512MiB-layout' {if($legacy.Sectors[1]*512 -ne 512MB){throw 'legacy geometry differs'}}
    foreach($fault in @('','mixed','unaligned','crc')){
        $path=Join-Path $output ('layout-'+$(if($fault){$fault}else{'15GiB'})+'.img');$disks.Add($path)
        [FactoryInstallerFixture]::Create($path,15360,$fault)
        if(!$fault){Check 'large-15GiB-layout' {$large=Layout $path;if($large.Sectors[1]*512 -ne 15GB -or $large.Sectors[2]*512 -ne 15GB){throw 'large geometry differs'}}}
        else{Refuse ('reject-layout-'+$fault) {Layout $path} $(if($fault -eq 'crc'){'checksum'}elseif($fault -eq 'mixed'){'sizes differ'}else{'slot size'})}
    }
    Refuse 'reject-unaligned-target' {[Elysium.Installation.FactoryImage]::ValidateCapacity((Get-Item -LiteralPath $rawPath).Length,8GB+1)} 'Target must fit'
    Check '128GB-default-reserves-maintenance-space' {
        $plan=[Elysium.Installation.FactoryImage]::PlanAllocation(128000000000,512,512,0,0,$false)
        if ($plan[0] -ne 4096 -or $plan[1] -ne 105621 -or $plan[2] -ne 8192) { throw 'Default disk allocation differs' }
    }
    Check 'custom-and-full-application-allocation' {
        $custom=[Elysium.Installation.FactoryImage]::PlanAllocation(20GB,512,512,3072,8192,$false)
        $full=[Elysium.Installation.FactoryImage]::PlanAllocation(20GB,512,512,3072,0,$true)
        if ($custom[2] -ne 6078 -or $full[2] -ne 0 -or $full[1] -ne 14270) { throw 'Custom disk allocation differs' }
    }
    Refuse 'reject-source-slot-shrink' {[Elysium.Installation.FactoryImage]::PlanAllocation(50GB,4096,512,1024,0,$false)} 'must fit the source'
    Refuse 'reject-data-over-capacity' {[Elysium.Installation.FactoryImage]::PlanAllocation(8GB,512,512,4096,8192,$false)} 'do not fit'
    Refuse 'reject-target-too-small' {[Elysium.Installation.FactoryImage]::ValidateCapacity((Get-Item -LiteralPath $rawPath).Length,1GB)} 'Target must fit'
    $rawManifest=Manifest $rawPath $legacy;$rawManifestPath=Join-Path $rawDirectory 'image.json';SaveManifest $rawManifest $rawManifestPath
    Check 'raw-inspect-compatibility' {$r=& $installer -ImageManifest $rawManifestPath -AllowDevelopment;if($r.status -ne 'VERIFIED' -or $r.sourceFormat -ne 'raw'){throw 'raw inspect differs'}}
    $existing=Join-Path $output 'existing.img';$disks.Add($existing);[IO.File]::WriteAllBytes($existing,[byte[]](1,2,3,4))
    Refuse 'reject-existing-target-before-write' {& $installer -ImageManifest $rawManifestPath -TargetImage $existing -TargetBytes 8GB -AllowDevelopment -AllowTestImage -Confirm:$false} 'must be a new file'
    Refuse 'sparse-helper-refuses-nonempty-file' {
        $input=[IO.File]::OpenRead($rawPath);$target=[IO.File]::Open($existing,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{[Elysium.Installation.FactoryImage]::InstallSparseFile($input,$target,$legacy,8GB,$rawManifest.image.sha256,$true)}finally{$target.Dispose();$input.Dispose()}
    } 'newly created empty file'
    if([Convert]::ToBase64String([IO.File]::ReadAllBytes($existing)) -ne 'AQIDBA=='){throw 'Existing target was changed'}
    Check 'raw-sparse-install-and-data-growth' {
        $targetPath=Join-Path $output 'raw-installed.img';$disks.Add($targetPath)
        $r=& $installer -ImageManifest $rawManifestPath -TargetImage $targetPath -TargetBytes 8GB -AllowDevelopment -AllowTestImage -Confirm:$false
        if($r.status -ne 'INSTALLED' -or !$r.imageReadbackVerified -or $r.dataPartitionBytes -le 4GB -or (Get-Item -LiteralPath $targetPath).Length -ne 8GB){throw 'Raw installation or >4GiB Data validation differs'}
        $null=Layout $targetPath
    }
    $gzipPath=Join-Path $gzipDirectory 'elysium-os-x86-64-uefi-ab-development.img.gz'
    [FactoryInstallerFixture]::Compress($rawPath,$gzipPath)
    $compressedManifest=$rawManifest|ConvertTo-Json -Depth 10|ConvertFrom-Json
    $compressedManifest|Add-Member -NotePropertyName compressedImage -NotePropertyValue @{filename=[IO.Path]::GetFileName($gzipPath);format='gzip';bytes=(Get-Item -LiteralPath $gzipPath).Length;sha256=(Get-FileHash -LiteralPath $gzipPath -Algorithm SHA256).Hash.ToLowerInvariant()}
    $gzipManifestPath=Join-Path $gzipDirectory 'image.json';SaveManifest $compressedManifest $gzipManifestPath
    Check 'gzip-inspect-without-raw-file' {$r=& $installer -ImageManifest $gzipManifestPath -AllowDevelopment;if($r.status -ne 'VERIFIED' -or $r.sourceFormat -ne 'gzip' -or $r.imageBytes -ne $rawManifest.image.bytes -or $r.sourceBytes -ge $r.imageBytes){throw 'gzip inspection differs'}}
    Check 'gzip-sparse-install-without-extraction' {
        $targetPath=Join-Path $output 'gzip-installed.img';$disks.Add($targetPath)
        $r=& $installer -ImageManifest $gzipManifestPath -TargetImage $targetPath -TargetBytes 8GB -AllowDevelopment -AllowTestImage -Confirm:$false
        if($r.status -ne 'INSTALLED' -or !$r.gptCopiesVerified -or !$r.imageReadbackVerified -or $r.dataPartitionBytes -le 4GB){throw 'gzip installation differs'}
        if(Test-Path -LiteralPath (Join-Path $gzipDirectory $rawManifest.image.filename)){throw 'A raw image was extracted beside the gzip'}
        $null=Layout $targetPath
    }
    Check 'nonsparse-writer-overwrites-stale-zero-regions' {
        $targetPath=Join-Path $output 'overwrite-installed.img';$disks.Add($targetPath)
        [FactoryInstallerFixture]::Create($targetPath,512,'')
        $input=[IO.File]::OpenRead($gzipPath);$target=[IO.File]::Open($targetPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try{
            $target.Position=3MB;$target.WriteByte(0x7f);$target.Position=66MB;$target.WriteByte(0x7f)
            $null=[Elysium.Installation.FactoryImage]::InstallCompressed($input,$target,$legacy,$rawManifest.image.bytes,$rawManifest.image.sha256,$false)
            $target.Position=3MB;if($target.ReadByte() -ne 0){throw 'Stale target bytes were skipped'}
            $target.Position=66MB;if($target.ReadByte() -ne 0){throw 'Stale target bytes were skipped'}
        }finally{$target.Dispose();$input.Dispose()}
    }
    Check 'allocated-existing-disk-clears-only-partition-growth' {
        $targetPath=Join-Path $output 'dirty-growth-installed.img'
        $disks.Add($targetPath)
        [FactoryInstallerFixture]::Create($targetPath,512,'')
        $input=[IO.File]::OpenRead($gzipPath)
        $target=[IO.File]::Open($targetPath,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        try {
            $target.SetLength(2GB)
            # A, B and Data begin at 65, 642 and 1219 MiB in this new allocation.
            $inside=@(577MB,641MB,(642MB-1),1154MB,(1219MB-1),1347MB,1412MB,(1414MB-1))
            foreach ($at in $inside) { $target.Position=$at; $target.WriteByte(0x7f) }
            $control=1414MB
            $target.Position=$control; $target.WriteByte(0x73)
            $blank=New-Object byte[] 4096
            $null=[Elysium.Installation.FactoryImage]::InstallAllocated($input,$target,$legacy,2GB,
                $rawManifest.image.sha256,$true,$false,577,195,[long[]]@(8192,8192),$blank,$blank)
            foreach ($at in $inside) {
                $target.Position=$at
                if ($target.ReadByte() -ne 0) { throw "Old partition data remained at byte $at" }
            }
            $target.Position=$control
            if ($target.ReadByte() -ne 0x73) { throw 'Installer changed the unallocated tail' }
        } finally { $target.Dispose(); $input.Dispose() }
    }
    GzipRefusal 'reject-compressed-hash' 'gzipsha' 'Compressed image hash'
    GzipRefusal 'reject-compressed-size' 'bytes' 'length differs'
    GzipRefusal 'reject-raw-hash' 'rawsha' 'Decompressed image hash'
    GzipRefusal 'reject-gzip-crc' 'crc' 'trailer checksum'
    GzipRefusal 'reject-gzip-isize' 'isize' 'trailer length'
    GzipRefusal 'reject-truncated-gzip' 'truncated' 'Truncated|truncated|hash differs'
    GzipRefusal 'reject-truncated-deflate-with-intact-trailer' 'deflate-truncated' 'Truncated|truncated'
    GzipRefusal 'reject-extra-gzip-bytes' 'trailing' 'truncated or contains trailing'
    GzipRefusal 'reject-concatenated-empty-member' 'concatenated' 'truncated or contains trailing'
    GzipRefusal 'reject-raw-expansion-beyond-manifest' 'short' 'exceeds its manifest length'
    GzipRefusal 'reject-raw-shorter-than-manifest' 'long' 'Truncated decompressed'
    $receipt.status='PASS';$receipt.rawBytes=$rawManifest.image.bytes;$receipt.gzipBytes=$compressedManifest.compressedImage.bytes
}catch{$receipt.status='FAIL';$receipt.error=$_.Exception.ToString();throw}
finally{
    # Only fixture disk files enumerated above are removed. Keep manifests/gzip/receipt.
    $deletionPlan=@(foreach($disk in $disks){if(Test-Path -LiteralPath $disk){$item=Get-Item -LiteralPath $disk -Force;@{path=$item.FullName;bytes=$item.Length}}})
    @{schemaVersion=1;scope='this fixture run only; all streams disposed; no VMs started';protected=$protected;diskFiles=$deletionPlan}|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $output 'cleanup-plan.json') -Encoding UTF8
    foreach($disk in $disks){
        if(!(Test-Path -LiteralPath $disk)){continue}
        $item=Get-Item -LiteralPath $disk -Force
        if(!$item.FullName.StartsWith($output+'\',[StringComparison]::OrdinalIgnoreCase) -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe fixture cleanup path'}
        Remove-Item -LiteralPath $item.FullName -Force
    }
    foreach($file in $protected){if((Get-FileHash -LiteralPath $file.path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $file.sha256){throw 'Protected installer source changed during fixture validation'}}
    $receipt.sourceProtectionVerified=$true
    $receipt|ConvertTo-Json -Depth 10|Set-Content -LiteralPath (Join-Path $output 'result.json') -Encoding UTF8
}
$receipt|ConvertTo-Json -Depth 10
