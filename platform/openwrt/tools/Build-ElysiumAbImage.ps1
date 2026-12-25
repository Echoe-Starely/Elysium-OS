[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ImageManifest,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$UpdatePublicKey,
    [string]$LinuxImageSigningKey,
    [switch]$OnlineOnly,
    [Nullable[UInt64]]$ReleaseCounter,
    [string]$UpdateBaseUrl,
    [ValidateRange(512,32768)][int]$RootSlotMiB=512,
    [ValidateRange(128,51200)][int]$DataMiB=128,
    [switch]$GrowDataOnInstall,
    [switch]$ConfigurableInstall,
    [switch]$SingleRoot,
    [string]$FixtureSshPublicKey,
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
    if($LASTEXITCODE){throw 'Could not convert the A/B build input path.'}
    $converted.Trim()
}
$script=LinuxPath (Join-Path $PSScriptRoot 'Build-ElysiumAbImage.py')
$manifest=LinuxPath $ImageManifest
$output=LinuxPath $OutputDirectory
$updateArguments=@()
if($LinuxImageSigningKey){
    if(!$UpdatePublicKey -or $null -eq $ReleaseCounter){throw 'Image signing requires an installed update public key and counter.'}
    $updateArguments+=@('--image-signing-key',$LinuxImageSigningKey)
}
if($UpdatePublicKey -or $null -ne $ReleaseCounter){
    if(!$UpdatePublicKey -or $null -eq $ReleaseCounter){throw 'Update public key and installed counter must be supplied together.'}
    $updateArguments+=@('--update-public-key',(LinuxPath $UpdatePublicKey),'--release-counter',[string]$ReleaseCounter)
}
if($PSBoundParameters.ContainsKey('UpdateBaseUrl')){
    $updateArguments+=@('--update-base-url',$UpdateBaseUrl)
}
$growthArguments=@()
if($GrowDataOnInstall){$growthArguments=@('--data-growth')}
if($ConfigurableInstall){$growthArguments+=@('--configurable-install')}
if($OnlineOnly){$growthArguments+=@('--online-only')}
if($SingleRoot){$growthArguments+=@('--single-root')}
$fixtureArguments=@()
if($FixtureSshPublicKey){$fixtureArguments=@('--fixture-ssh-public-key',(LinuxPath $FixtureSshPublicKey))}
& wsl -d $Distribution -u root --exec python3 $script --manifest $manifest --output $output --root-slot-mib $RootSlotMiB --data-mib $DataMiB @updateArguments @growthArguments @fixtureArguments
if($LASTEXITCODE){throw "A/B development image build failed: $LASTEXITCODE"}
