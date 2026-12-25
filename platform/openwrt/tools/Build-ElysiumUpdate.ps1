[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ImageManifest,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][string]$LinuxSigningKey,
    [Parameter(Mandatory)][UInt64]$ReleaseCounter,
    [switch]$SingleRoot,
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
function LinuxPath([string]$Path){
    $absolute=$ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $converted=& wsl -d $Distribution -u root --exec wslpath -a -u $absolute
    if($LASTEXITCODE){throw 'Could not convert the update build input path.'}
    $converted.Trim()
}
$script=LinuxPath (Join-Path $PSScriptRoot 'Build-ElysiumUpdate.py')
$manifest=LinuxPath $ImageManifest
$output=LinuxPath $OutputDirectory
$layoutArguments = @()
if ($SingleRoot) { $layoutArguments += '--single-root' }
& wsl -d $Distribution -u root --exec python3 $script --manifest $manifest --output $output --signing-key $LinuxSigningKey --release-counter $ReleaseCounter @layoutArguments
if($LASTEXITCODE){throw "Signed development update build failed: $LASTEXITCODE"}
