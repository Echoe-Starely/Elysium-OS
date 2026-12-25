[CmdletBinding()]
param(
  [string]$ConfigurationPath,
  [string]$ImagePath,
  [string]$FirmwarePath,
  [string]$RuntimePath,
  [switch]$EnableLocalSsh,
  [switch]$ShowCommand
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedConfigurationPath) $configuration.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($configuration.disk.artifact)

& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $resolvedConfigurationPath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if (-not $runtime) {
  throw 'QEMU runtime was not found. Install QEMU or pass its directory with -RuntimePath.'
}

if (-not $ImagePath) {
  $imageFilename = $artifact.filename -replace '\.gz$', ''
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$imageFilename"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)
if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
  throw "Prepared OpenWrt image not found: $resolvedImagePath. Run .\Infrastructure\Qemu\Prepare-QemuBaseline.ps1 -Download first."
}

if (-not $FirmwarePath) {
  $FirmwarePath = $runtime.Firmware
}
if (-not $FirmwarePath) {
  throw 'UEFI firmware was not found beside QEMU. Supply the read-only firmware code file with -FirmwarePath.'
}
$resolvedFirmwarePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($FirmwarePath)
if (-not (Test-Path -LiteralPath $resolvedFirmwarePath -PathType Leaf)) {
  throw "UEFI firmware not found: $resolvedFirmwarePath"
}

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-M0-N5105',
  '-machine', $configuration.machine,
  '-m', [string]$configuration.memoryMiB,
  '-smp', [string]$configuration.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$resolvedFirmwarePath",
  '-drive', "file=$resolvedImagePath,format=$($configuration.disk.format),if=$($configuration.disk.interface),snapshot=on",
  '-no-reboot'
)) {
  $arguments.Add($argument)
}

foreach ($network in @($configuration.networks)) {
  if ($network.backend -ne 'user' -or -not $network.restrict) {
    throw "Refusing to start non-isolated network '$($network.role)'."
  }
  $netdev = "user,id=$($network.role),restrict=on,net=$($network.ipv4Network),host=$($network.hostAddress)"
  if ($EnableLocalSsh -and $network.role -eq $configuration.optionalLocalSsh.networkRole) {
    $ssh = $configuration.optionalLocalSsh
    $netdev += ",hostfwd=tcp:$($ssh.bindAddress):$($ssh.hostPort)-$($ssh.guestAddress):$($ssh.guestPort)"
  }
  $arguments.Add('-netdev')
  $arguments.Add($netdev)
  $arguments.Add('-device')
  $arguments.Add("$($network.model),netdev=$($network.role),mac=$($network.mac)")
}

if ($ShowCommand) {
  Write-Output ($runtime.Qemu + ' ' + (($arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '))
  return
}

. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null

Write-Output 'Starting an isolated two-NIC QEMU guest. The base image is protected by a temporary snapshot layer.'
if ($EnableLocalSsh) {
  Write-Output "Loopback-only SSH forwarding is enabled on 127.0.0.1:$($configuration.optionalLocalSsh.hostPort)."
}
& $runtime.Qemu @arguments
