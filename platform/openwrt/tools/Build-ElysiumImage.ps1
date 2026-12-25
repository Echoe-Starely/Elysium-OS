[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProductManifest,
    [Parameter(Mandatory)][string]$ConsoleDirectory,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$ImageBuilderArchive,
    [switch]$IncludeContainerEngine,
    [string]$WorldArtifactsDirectory,
    [string]$Distribution='Ubuntu-24.04'
)
$ErrorActionPreference='Stop'
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../../..'))
. (Join-Path $project 'Infrastructure/Qemu/QemuArtifactBudget.ps1')
$main=Assert-QemuArtifactBudget -ProjectRoot $project
$nestedRoot=Join-Path $project '.tmp/service-release-runtime-220/third-full-attempt/view'
if(Test-Path -LiteralPath $nestedRoot){
    $nested=Assert-QemuArtifactBudget -ProjectRoot $nestedRoot
    if($main.AllocatedBytes+$nested.AllocatedBytes -gt $main.MaximumEvidenceBytes){throw 'Combined QEMU evidence requires cleanup.'}
}
$profile=Get-Content -LiteralPath (Join-Path $project 'platform/openwrt/profiles/n5105/profile.json') -Raw|ConvertFrom-Json
$artifact=$profile.buildBaseline.artifacts.imageBuilder
if(!$ImageBuilderArchive){
    $ImageBuilderArchive=Join-Path $project ('.tmp/openwrt-sdk/downloads/'+$artifact.filename)
    if(!(Test-Path -LiteralPath $ImageBuilderArchive)){
        $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $ImageBuilderArchive))
        Invoke-WebRequest -Uri ($profile.buildBaseline.source+$artifact.filename) -OutFile ($ImageBuilderArchive+'.partial')
        if((Get-FileHash -LiteralPath ($ImageBuilderArchive+'.partial')).Hash.ToLowerInvariant() -cne $artifact.sha256){throw 'Downloaded ImageBuilder checksum differs.'}
        Move-Item -LiteralPath ($ImageBuilderArchive+'.partial') -Destination $ImageBuilderArchive
    }
}
function LinuxPath([string]$Path){
    $absolute=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $converted=& wsl -d $Distribution -u root --exec wslpath -a -u $absolute
    if($LASTEXITCODE){throw 'Could not convert the build input path.'}
    $converted.Trim()
}
$script=LinuxPath (Join-Path $PSScriptRoot 'Build-ElysiumImage.py')
$archive=LinuxPath $ImageBuilderArchive
$product=LinuxPath $ProductManifest
$console=LinuxPath $ConsoleDirectory
$output=LinuxPath $OutputDirectory
$builder='/root/.cache/elysium-imagebuilders/'+$artifact.filename.Replace('.tar.zst','')
$arguments=@($script,'--archive',$archive,'--builder',$builder,'--product-manifest',$product,'--console',$console,'--output',$output)
if($IncludeContainerEngine){$arguments+='--container-engine'}
if($WorldArtifactsDirectory){$arguments+=@('--world-artifacts',(LinuxPath $WorldArtifactsDirectory))}
& wsl -d $Distribution -u root --exec python3 @arguments
if($LASTEXITCODE){throw "Development image build failed: $LASTEXITCODE"}
