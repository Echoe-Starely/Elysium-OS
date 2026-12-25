[CmdletBinding()]
param(
  [string]$MatrixPath
)

$ErrorActionPreference = 'Stop'
if (-not $MatrixPath) {
  $MatrixPath = Join-Path $PSScriptRoot 'openwrt-compatibility-matrix.json'
}
$resolvedMatrixPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($MatrixPath)
if (-not (Test-Path -LiteralPath $resolvedMatrixPath -PathType Leaf)) {
  throw "Compatibility matrix not found: $resolvedMatrixPath"
}

$matrix = Get-Content -LiteralPath $resolvedMatrixPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$matrixDirectory = Split-Path -Parent $resolvedMatrixPath
$failures = [System.Collections.Generic.List[string]]::new()

if ($matrix.schemaVersion -ne 1) {
  $failures.Add('schemaVersion must be 1.')
}
$runtimeManifestPath = [System.IO.Path]::GetFullPath((Join-Path $matrixDirectory $matrix.qemuRuntime))
if (-not (Test-Path -LiteralPath $runtimeManifestPath -PathType Leaf)) {
  $failures.Add("QEMU runtime manifest does not exist: $runtimeManifestPath")
} else {
  $runtimeManifest = Get-Content -LiteralPath $runtimeManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
  if ($runtimeManifest.installer.sha512 -notmatch '^[0-9a-f]{128}$') {
    $failures.Add('The Windows QEMU installer is missing an immutable SHA-512.')
  }
  if ($runtimeManifest.installer.source -notmatch '^https://qemu\.weilnetz\.de/w64/') {
    $failures.Add('The Windows QEMU installer source is unexpected.')
  }
}
if (-not $matrix.policy.requiredArtifactsMustBePinned -or -not $matrix.policy.dailySnapshotsCannotBecomeSupported) {
  $failures.Add('Required releases must be pinned and daily snapshots must remain unsupported.')
}
if (-not $matrix.policy.kernelModulesRebuiltPerRelease) {
  $failures.Add('Kernel modules must be rebuilt with every OpenWrt release.')
}
if ($matrix.policy.systemUpgradeUnit -ne 'kernel + modules + base image') {
  $failures.Add('Kernel, modules and base image must remain one upgrade unit.')
}

$channels = @($matrix.channels)
$channelsById = @{}
foreach ($channel in $channels) {
  if ($channelsById.ContainsKey($channel.id)) {
    $failures.Add("Duplicate compatibility channel '$($channel.id)'.")
  } else {
    $channelsById[$channel.id] = $channel
  }
}
foreach ($requiredChannel in @($matrix.policy.requiredChannels)) {
  if (-not $channelsById.ContainsKey($requiredChannel)) {
    $failures.Add("Required channel '$requiredChannel' is missing.")
  } elseif ($channelsById[$requiredChannel].status -ne 'required') {
    $failures.Add("Required channel '$requiredChannel' is not marked required.")
  }
}

$baseline = $channelsById['frozen-baseline']
if ($baseline) {
  if ($baseline.release -match 'SNAPSHOT' -or $baseline.release -notmatch '^\d+\.\d+\.\d+$') {
    $failures.Add('The frozen baseline must be an immutable stable release.')
  }
  if ($baseline.packageManager -ne 'apk') {
    $failures.Add('OpenWrt 25.12 compatibility must be tested with apk.')
  }
  $profilePath = [System.IO.Path]::GetFullPath((Join-Path $matrixDirectory $baseline.profile))
  $qemuConfigurationPath = [System.IO.Path]::GetFullPath((Join-Path $matrixDirectory $baseline.qemuConfiguration))
  if (-not (Test-Path -LiteralPath $profilePath -PathType Leaf)) {
    $failures.Add("Frozen profile does not exist: $profilePath")
  } else {
    $profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($profile.buildBaseline.release -ne $baseline.release -or $profile.buildBaseline.kernel -ne $baseline.kernel) {
      $failures.Add('Frozen matrix release or kernel does not match the N5105 profile.')
    }
    $artifact = $profile.buildBaseline.artifacts.($baseline.artifact)
    if (-not $artifact -or $artifact.sha256 -notmatch '^[0-9a-f]{64}$') {
      $failures.Add('Frozen baseline artifact is missing an immutable SHA-256.')
    }
  }
  if (-not (Test-Path -LiteralPath $qemuConfigurationPath -PathType Leaf)) {
    $failures.Add("QEMU configuration does not exist: $qemuConfigurationPath")
  }
}

$stableLatest = $channelsById['stable-latest']
if ($stableLatest) {
  if ($stableLatest.release -notmatch ('^' + [regex]::Escape($matrix.policy.supportedStableSeries) + '\.\d+$')) {
    $failures.Add('The latest stable release is outside the supported stable series.')
  }
  if ($stableLatest.aliasOf -and -not $channelsById.ContainsKey($stableLatest.aliasOf)) {
    $failures.Add("Latest stable alias '$($stableLatest.aliasOf)' does not exist.")
  }
}

$candidate = $channelsById[$matrix.policy.advisoryChannel]
if (-not $candidate) {
  $failures.Add('The next release candidate advisory channel is missing.')
} elseif ($candidate.release -and $candidate.release -match 'SNAPSHOT') {
  $failures.Add('A daily snapshot cannot be pinned as the next release candidate.')
}

$requiredGates = @('boot-completes', 'upstream-default-lan-is-eth0', 'upstream-default-wan-is-eth1', 'package-manager-is-apk', 'elysiumd-install-start-stop-upgrade-remove', 'system-snapshot-contract-passes', 'base-image-remains-unmodified')
foreach ($gate in $requiredGates) {
  if (@($matrix.requiredGates) -notcontains $gate) {
    $failures.Add("Required gate '$gate' is missing.")
  }
}

$plannedProductNetworkGates = @('two-port-role-assignment', 'four-port-role-assignment', 'six-port-role-assignment', 'eight-port-role-assignment', 'role-persistence-by-hardware-identity', 'new-port-remains-unassigned-until-confirmed')
foreach ($gate in $plannedProductNetworkGates) {
  if (@($matrix.plannedProductNetworkGates) -notcontains $gate) {
    $failures.Add("Compatibility matrix is missing planned product network gate '$gate'.")
  }
}

if ($failures.Count -gt 0) {
  throw ("Compatibility matrix validation failed:`n- " + ($failures -join "`n- "))
}

[pscustomobject]@{
  Matrix = $resolvedMatrixPath
  FrozenBaseline = $baseline.release
  StableLatest = $stableLatest.release
  NextCandidate = if ($candidate.release) { $candidate.release } else { 'waiting' }
  RequiredGates = @($matrix.requiredGates).Count
  Result = 'PASS'
}
