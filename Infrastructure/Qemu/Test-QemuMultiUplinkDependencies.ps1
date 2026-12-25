[CmdletBinding()]
param(
  [string]$ProductFixtureManifestPath,
  [string]$InstalledFileReceiptPath,
  [string]$DependencyManifestPath,
  [string]$DependencyCacheDirectory,
  [string]$NetworkAccessDependencyManifestPath,
  [string]$NetworkAccessDependencyCacheDirectory,
  [string]$ImagePath,
  [string]$RuntimePath,
  [string]$NetworkControlBinaryPath,
  [ValidateRange(30, 300)]
  [int]$TimeoutSeconds = 120,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort,
  [switch]$ValidateControlService,
  [switch]$ValidatePackagedControlService,
  [switch]$ValidateAuthenticatedGateway,
  [switch]$ValidateUplinkRuntime,
  [switch]$ValidateHomeNetwork,
  [switch]$ValidateNetworkAccess,
  [switch]$ValidateSystemStatus,
  [switch]$ValidatePackageRecovery,
  [switch]$ValidatePackageLifecycle,
  [switch]$ValidatePackageCapabilities,
  [switch]$ValidateNativeApplications,
  [switch]$ValidateNativeApplicationReview,
  [switch]$ValidateNativeApplicationRuntime,
  [switch]$ValidatePackageTaskList,
  [switch]$ValidateHttpResources
)

$ErrorActionPreference = 'Stop'
if ($ValidatePackageCapabilities -and !$ValidatePackageLifecycle) { throw 'Package capability verification requires the complete lifecycle gate.' }
if ($ValidateNativeApplications -and !$ValidatePackageLifecycle) { throw 'Native application verification requires the complete lifecycle gate.' }
if ($ValidateNativeApplicationReview -and (!$ValidatePackageLifecycle -or !$ValidateNativeApplications)) { throw 'Native upgrade review requires the complete lifecycle and declaration gates.' }
if ($ValidateNativeApplicationRuntime -and (!$ValidatePackageLifecycle -or !$ValidateNativeApplications)) { throw 'Native runtime verification requires the complete lifecycle and declaration gates.' }
if ($ValidatePackageTaskList -and !$ValidatePackageLifecycle) { throw 'Task list verification requires the complete lifecycle gate.' }
if ($ValidateHttpResources -and !$ValidatePackageLifecycle) { throw 'HTTP resource verification requires the complete lifecycle gate.' }
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$topologyPath = Join-Path $PSScriptRoot 'product-network-topology.json'
$prepareDependenciesPath = Join-Path $projectRoot 'platform\openwrt\tools\Prepare-MultiUplinkDependencies.ps1'
$validateNetworkAccessDependencies = $ValidateNetworkAccess -or $ValidateSystemStatus -or $ValidatePackageRecovery -or $ValidatePackageLifecycle
$validateAuthenticatedHttp = $ValidateAuthenticatedGateway -or $ValidateUplinkRuntime -or $ValidateHomeNetwork -or $ValidateNetworkAccess -or $ValidateSystemStatus -or $ValidatePackageRecovery
$readOnlyGatewayGate = $ValidateSystemStatus -or $ValidatePackageRecovery
$validateAnyControlService = $ValidateControlService -or $ValidatePackagedControlService -or $validateAuthenticatedHttp
$selectedGateCount = @(@($ValidateControlService, $ValidatePackagedControlService, $ValidateAuthenticatedGateway, $ValidateUplinkRuntime, $ValidateHomeNetwork, $ValidateNetworkAccess, $ValidateSystemStatus, $ValidatePackageRecovery, $ValidatePackageLifecycle) | Where-Object { $_ }).Count
if ($selectedGateCount -gt 1) {
  throw 'Choose one control or authenticated-gateway gate at a time.'
}

if (-not $ProductFixtureManifestPath) {
  $defaultRelease = if ($ValidatePackageLifecycle) { 1026 } elseif ($ValidatePackageRecovery) { 1020 } elseif ($ValidateSystemStatus) { 1019 } elseif ($ValidateNetworkAccess) { 1017 } elseif ($ValidateHomeNetwork) { 1016 } elseif ($ValidateUplinkRuntime) { 1014 } elseif ($ValidateAuthenticatedGateway) { 1011 } else { 1007 }
  $ProductFixtureManifestPath = Join-Path $projectRoot ".tmp\openwrt-artifacts\x86_64\apk-product-fixture\elysiumd-0.1.0-r$defaultRelease.json"
}
if (-not $DependencyManifestPath) {
  $DependencyManifestPath = Join-Path $projectRoot 'platform\openwrt\profiles\multi-uplink-artifacts.json'
}
if (-not $DependencyCacheDirectory) {
  $DependencyCacheDirectory = Join-Path $projectRoot '.tmp\openwrt-dependencies\multi-uplink'
}
if ($validateNetworkAccessDependencies -and -not $NetworkAccessDependencyManifestPath) {
  $NetworkAccessDependencyManifestPath = Join-Path $projectRoot 'platform\openwrt\profiles\network-access-artifacts.json'
}
if ($validateNetworkAccessDependencies -and -not $NetworkAccessDependencyCacheDirectory) {
  $NetworkAccessDependencyCacheDirectory = Join-Path $projectRoot '.tmp\openwrt-dependencies\network-access'
}

$productManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProductFixtureManifestPath)
$dependencyManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyManifestPath)
$dependencyCacheRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyCacheDirectory)
$productManifest = Get-Content -LiteralPath $productManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
if ($ValidateUplinkRuntime -and @($productManifest.currentSource.runtimeDependencies | Where-Object {
      $_ -in @('ddns-scripts', 'ddns-scripts-services', 'wireguard-tools', 'kmod-wireguard')
    }).Count -gt 0) {
  # Current full product fixtures need the frozen extension even when the gate
  # exercises uplink recovery. Legacy procd/mwan3-only fixtures keep their closure.
  $validateNetworkAccessDependencies = $true
  if (-not $NetworkAccessDependencyManifestPath) {
    $NetworkAccessDependencyManifestPath = Join-Path $projectRoot 'platform\openwrt\profiles\network-access-artifacts.json'
  }
  if (-not $NetworkAccessDependencyCacheDirectory) {
    $NetworkAccessDependencyCacheDirectory = Join-Path $projectRoot '.tmp\openwrt-dependencies\network-access'
  }
}
$dependencyManifest = Get-Content -LiteralPath $dependencyManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$networkAccessDependencyManifest = $null
$networkAccessDependencyCacheRoot = $null
if ($validateNetworkAccessDependencies) {
  $networkAccessDependencyManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NetworkAccessDependencyManifestPath)
  $networkAccessDependencyCacheRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NetworkAccessDependencyCacheDirectory)
  $networkAccessDependencyManifest = Get-Content -LiteralPath $networkAccessDependencyManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
}
$productPackagePath = Join-Path (Split-Path -Parent $productManifestPath) $productManifest.package.filename
if ($ValidateControlService -and -not $NetworkControlBinaryPath) {
  $NetworkControlBinaryPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysium-networkd'
}
$networkControlBinary = $null
$networkControlBinaryHash = $null
if ($ValidateControlService) {
  $NetworkControlBinaryPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NetworkControlBinaryPath)
  $networkControlChecksumPath = "$NetworkControlBinaryPath.sha256"
  if (-not (Test-Path -LiteralPath $NetworkControlBinaryPath -PathType Leaf) -or
      -not (Test-Path -LiteralPath $networkControlChecksumPath -PathType Leaf)) {
    throw 'The current-source network-control binary or checksum is missing.'
  }
  $networkControlBinary = Get-Item -LiteralPath $NetworkControlBinaryPath
  $networkControlBinaryHash = (Get-FileHash -LiteralPath $NetworkControlBinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $networkControlChecksum = (Get-Content -LiteralPath $networkControlChecksumPath -Raw -Encoding ASCII).Trim()
  if ($networkControlChecksum -ne "$networkControlBinaryHash  elysium-networkd") {
    throw 'The current-source network-control binary does not match its checksum.'
  }
  & git -C $projectRoot diff --quiet HEAD -- crates/elysiumd/src/network_control.rs crates/elysiumd/src/network_role_pending_store.rs crates/elysiumd/src/network_ports.rs crates/elysiumd/src/network_uplinks.rs crates/elysiumd/src/network_role_executor.rs crates/elysiumd/src/openwrt_multi_uplink_candidate.rs crates/elysiumd/src/openwrt_multi_uplink_plan.rs crates/elysiumd/src/openwrt_multi_uplink_transaction.rs Infrastructure/Qemu/Test-QemuMultiUplinkDependencies.ps1
  if ($LASTEXITCODE -ne 0) {
    throw 'The formal multi-uplink control inputs differ from committed source.'
  }
}

if (-not $productManifest.testOnly -or $productManifest.package.version -notmatch '^0\.1\.0-r[1-9][0-9]{3}$') {
  throw 'The QEMU gate requires a numbered test-only product fixture.'
}
if ($ValidatePackagedControlService -or $validateAuthenticatedHttp) {
  $runtimeDependencies = @($productManifest.currentSource.runtimeDependencies)
  $requiredRuntimeDependencies = @('procd', 'mwan3')
  if ($validateNetworkAccessDependencies) {
    $requiredRuntimeDependencies += @('ddns-scripts', 'ddns-scripts-services', 'wireguard-tools', 'kmod-wireguard')
  }
  if (@($requiredRuntimeDependencies | Where-Object { $_ -notin $runtimeDependencies }).Count -ne 0) {
    throw 'The complete packaged-control gate is missing a required runtime dependency.'
  }
}

if ($validateAuthenticatedHttp) {
  & git -C $projectRoot diff --quiet HEAD -- crates/elysiumd/src/auth.rs crates/elysiumd/src/main.rs crates/elysiumd/src/network_access.rs crates/elysiumd/src/network_control.rs crates/elysiumd/src/network_gateway.rs crates/elysiumd/src/server.rs crates/elysiumd/src/uplink_runtime.rs crates/elysiumd/src/home_network.rs crates/elysiumd/src/openwrt_home_network_candidate.rs crates/elysiumd/src/openwrt_home_network_transaction.rs crates/elysiumd/src/openwrt_network_access_candidate.rs crates/elysiumd/src/openwrt_network_access_transaction.rs crates/elysiumd/src/network_role_executor.rs crates/elysiumd/src/network_role_pending_store.rs platform/openwrt/package/elysiumd Infrastructure/Qemu/Test-QemuMultiUplinkDependencies.ps1 Infrastructure/Qemu/fixtures/Invoke-PackageRecoveryServiceGate.ps1
  if ($LASTEXITCODE -ne 0) {
    throw 'The authenticated gateway gate inputs differ from committed source.'
  }
}
if ($productManifest.package.filename -notmatch '^[A-Za-z0-9._+~-]+\.apk$') {
  throw 'The product fixture filename is unsafe.'
}
if (-not (Test-Path -LiteralPath $productPackagePath -PathType Leaf)) {
  throw "The product fixture is missing: $productPackagePath"
}
$productPackage = Get-Item -LiteralPath $productPackagePath
$productPackageHash = (Get-FileHash -LiteralPath $productPackagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($productPackage.Length -ne [long]$productManifest.package.bytes -or
    $productPackageHash -ne $productManifest.package.sha256) {
  throw 'The product fixture does not match its manifest.'
}

$sourceRevision = (& git -C $projectRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) {
  throw 'The current source revision could not be resolved.'
}
if (-not $ValidateControlService -and $productManifest.currentSource.revision -ne $sourceRevision) {
  & git -C $projectRoot cat-file -e "$($productManifest.currentSource.revision)^{commit}"
  if ($LASTEXITCODE -ne 0) {
    throw 'The product fixture source revision does not exist in this repository.'
  }
  & git -C $projectRoot diff --quiet $productManifest.currentSource.revision $sourceRevision -- Cargo.toml Cargo.lock crates/elysiumd vendor/tar platform/openwrt/package/elysiumd platform/openwrt/tools/Build-Elysiumd.ps1 platform/openwrt/tools/Build-ElysiumdProductFixture.ps1 platform/openwrt/tools/build-elysiumd-upgrade-fixture.sh
  if ($LASTEXITCODE -ne 0) {
    throw 'Product inputs changed after the fixture was built; rebuild the numbered product fixture.'
  }
}

$dependencyResult = & $prepareDependenciesPath -CacheDirectory $dependencyCacheRoot
$networkAccessOverrideByteDelta = 0L
if (-not $dependencyResult.HashesVerified -or
    $dependencyResult.PackageCount -ne 50 -or
    $dependencyResult.PackageVersion -ne '2.12.0-r3') {
  throw 'The frozen multi-uplink dependency cache did not pass host verification.'
}
if ($validateNetworkAccessDependencies) {
  if ($networkAccessDependencyManifest.openWrtRelease -ne $dependencyManifest.openWrtRelease -or
      $networkAccessDependencyManifest.architecture -ne $dependencyManifest.architecture -or
      $networkAccessDependencyManifest.kernelAbi -ne $dependencyManifest.kernelAbi -or
      $networkAccessDependencyManifest.extends -ne (Split-Path -Leaf $dependencyManifestPath) -or
      @($networkAccessDependencyManifest.artifacts).Count -ne [int]$networkAccessDependencyManifest.additionalPackageCount) {
    throw 'The network-access dependency extension does not match the frozen OpenWrt baseline.'
  }
  $additionalBytes = 0L
  foreach ($artifact in $networkAccessDependencyManifest.artifacts) {
    $path = Join-Path (Join-Path $networkAccessDependencyCacheRoot 'packages') $artifact.filename
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
      throw "A frozen network-access dependency is missing: $path"
    }
    $file = Get-Item -LiteralPath $path
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($file.Length -ne [long]$artifact.bytes -or $hash -ne $artifact.sha256) {
      throw "A frozen network-access dependency failed host verification: $($artifact.filename)"
    }
    $additionalBytes += $file.Length
  }
  if ($additionalBytes -ne [long]$networkAccessDependencyManifest.additionalTotalBytes) {
    throw 'The network-access dependency byte total does not match its manifest.'
  }
  $overrideNames = @($networkAccessDependencyManifest.packageOverrides.name)
  if ($overrideNames.Count -ne @($overrideNames | Select-Object -Unique).Count) {
    throw 'The network-access package overrides contain duplicate names.'
  }
  foreach ($override in $networkAccessDependencyManifest.packageOverrides) {
    $parentArtifacts = @($dependencyManifest.artifacts | Where-Object name -eq $override.name)
    if ($parentArtifacts.Count -ne 1 -or
        $override.filename -ne $parentArtifacts[0].filename -or
        $override.repository -ne $parentArtifacts[0].repository -or
        $override.version -ne $parentArtifacts[0].version -or
        $override.replacesSha256 -ne $parentArtifacts[0].sha256) {
      throw "A network-access package override does not exactly replace its parent artifact: $($override.name)"
    }
    $path = Join-Path (Join-Path $networkAccessDependencyCacheRoot 'package-overrides') $override.filename
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
      throw "A frozen network-access package override is missing: $path"
    }
    $file = Get-Item -LiteralPath $path
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($file.Length -ne [long]$override.bytes -or $hash -ne $override.sha256) {
      throw "A frozen network-access package override failed host verification: $($override.filename)"
    }
    $networkAccessOverrideByteDelta += $file.Length - [long]$parentArtifacts[0].bytes
  }
  foreach ($repository in $networkAccessDependencyManifest.repositoryOverrides) {
    if ($repository.id -notin @($dependencyManifest.repositories.id)) {
      throw "A network-access repository override has an unknown id: $($repository.id)"
    }
    foreach ($spec in @($repository.index, $repository.signatureAsc)) {
      $path = Join-Path (Join-Path $networkAccessDependencyCacheRoot 'indexes') $spec.localFilename
      if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "A frozen network-access repository index is missing: $path"
      }
      $file = Get-Item -LiteralPath $path
      $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($file.Length -ne [long]$spec.bytes -or $hash -ne $spec.sha256) {
        throw "A frozen network-access repository index failed host verification: $($spec.localFilename)"
      }
    }
  }
}

$baseline = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $baselinePath) $baseline.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$imageArtifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)
if (-not $ImagePath) {
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$($imageArtifact.filename -replace '\.gz$', '')"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)

& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $baselinePath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
& (Join-Path $PSScriptRoot 'Test-QemuProductTopology.ps1') -ConfigurationPath $topologyPath | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if (-not $runtime -or -not $runtime.Firmware) {
  throw 'QEMU and x86-64 UEFI firmware are required.'
}
foreach ($client in @('ssh', 'scp')) {
  if (-not (Get-Command $client -ErrorAction SilentlyContinue)) {
    throw "The OpenSSH '$client' client is required."
  }
}

if (-not $ManagementHostPort) {
  $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
  try {
    $listener.Start()
    $ManagementHostPort = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
  } finally {
    $listener.Stop()
  }
}
$qmpHostPort = $null
if ($ValidateUplinkRuntime) {
  do {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try {
      $listener.Start()
      $qmpHostPort = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    } finally {
      $listener.Stop()
    }
  } while ($qmpHostPort -eq $ManagementHostPort)
}
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount 3 -ConfigurationPath $topologyPath -EnableLocalManagement -ManagementHostPort $ManagementHostPort
$managementNetwork = @($topology.Networks | Where-Object HasManagementForwarding)
if ($managementNetwork.Count -ne 1) {
  throw 'Expected exactly one loopback-only management forwarding.'
}

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = if ($ValidatePackageLifecycle) {
  "package-lifecycle-qemu-$timestamp"
} elseif ($ValidatePackagedControlService) {
  "multi-uplink-packaged-control-qemu-$timestamp"
} elseif ($ValidatePackageRecovery) {
  "package-recovery-service-qemu-$timestamp"
} elseif ($ValidateSystemStatus) {
  "system-status-qemu-$timestamp"
} elseif ($ValidateNetworkAccess) {
  "network-access-qemu-$timestamp"
} elseif ($ValidateHomeNetwork) {
  "home-network-qemu-$timestamp"
} elseif ($ValidateUplinkRuntime) {
  "uplink-runtime-qemu-$timestamp"
} elseif ($ValidateAuthenticatedGateway) {
  "authenticated-network-gateway-qemu-$timestamp"
} elseif ($ValidateControlService) {
  "multi-uplink-control-qemu-$timestamp"
} else {
  "multi-uplink-deps-qemu-$timestamp"
}
$stagingRoot = Join-Path $projectRoot ".tmp\qemu\staging\$prefix"
$serialLogPath = Join-Path $evidenceDirectory "$prefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$prefix-qemu-error.log"
$copyLogPath = Join-Path $evidenceDirectory "$prefix-scp.txt"
$transferHashLogPath = Join-Path $evidenceDirectory "$prefix-transfer-hashes.txt"
$negativeTrustLogPath = Join-Path $evidenceDirectory "$prefix-empty-keyring.txt"
$trustedVerifyLogPath = Join-Path $evidenceDirectory "$prefix-trusted-verify.txt"
$installLogPath = Join-Path $evidenceDirectory "$prefix-apk-add.txt"
$productInstallLogPath = Join-Path $evidenceDirectory "$prefix-product-apk-add.txt"
$probeLogPath = Join-Path $evidenceDirectory "$prefix-probe.txt"
$controlRequestPath = Join-Path $evidenceDirectory "$prefix-control-request.json"
$httpRequestPath = Join-Path $evidenceDirectory "$prefix-http-request.txt"
$homeNetworkTracePath = Join-Path $evidenceDirectory "$prefix-home-network-trace.json"
$networkAccessTracePath = Join-Path $evidenceDirectory "$prefix-network-access-trace.json"
$systemStatusTracePath = Join-Path $evidenceDirectory "$prefix-system-status-trace.json"
$uplinkTracePath = Join-Path $evidenceDirectory "$prefix-uplink-trace.json"
$uplinkDiagnosticPath = Join-Path $evidenceDirectory "$prefix-uplink-diagnostic.txt"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$guestRepositoryRoot = '/tmp/elysium-multi-uplink'
$guestProductPackage = "/tmp/$($productManifest.package.filename)"
$guestNetworkControlBinary = '/tmp/elysium-networkd-current'

New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
$checksumLines = [Collections.Generic.List[string]]::new()
$repositoryLines = [Collections.Generic.List[string]]::new()
foreach ($repository in $dependencyManifest.repositories) {
  if ($repository.id -notmatch '^[a-z0-9-]+$') {
    throw "Unsafe repository id: $($repository.id)"
  }
  $repositoryDirectory = Join-Path $stagingRoot $repository.id
  New-Item -ItemType Directory -Path $repositoryDirectory -Force | Out-Null
  $repositoryLines.Add("file://$guestRepositoryRoot/$($repository.id)/packages.adb")

  $repositoryOverride = @()
  if ($validateNetworkAccessDependencies) {
    $repositoryOverride = @($networkAccessDependencyManifest.repositoryOverrides | Where-Object id -eq $repository.id)
  }
  if ($repositoryOverride.Count -gt 1) { throw "Duplicate repository override: $($repository.id)" }
  $effectiveRepository = if ($repositoryOverride.Count -eq 1) { $repositoryOverride[0] } else { $repository }
  $repositoryIndexRoot = if ($repositoryOverride.Count -eq 1) {
    Join-Path $networkAccessDependencyCacheRoot 'indexes'
  } else {
    Join-Path $dependencyCacheRoot 'indexes'
  }

  $repositoryFiles = @(
    [pscustomobject]@{ Spec = $effectiveRepository.index; Destination = 'packages.adb' },
    [pscustomobject]@{ Spec = $effectiveRepository.signatureAsc; Destination = 'packages.adb.asc' }
  )
  if ($null -ne $effectiveRepository.signatureSig) {
    $repositoryFiles += [pscustomobject]@{ Spec = $effectiveRepository.signatureSig; Destination = 'packages.adb.sig' }
  }
  foreach ($repositoryFile in $repositoryFiles) {
    $source = Join-Path $repositoryIndexRoot $repositoryFile.Spec.localFilename
    $destination = Join-Path $repositoryDirectory $repositoryFile.Destination
    Copy-Item -LiteralPath $source -Destination $destination
    $checksumLines.Add("$($repositoryFile.Spec.sha256)  $($repository.id)/$($repositoryFile.Destination)")
  }
}

foreach ($artifact in $dependencyManifest.artifacts) {
  if ($artifact.filename -notmatch '^[A-Za-z0-9._+~-]+\.apk$') {
    throw "Unsafe dependency filename: $($artifact.filename)"
  }
  $effectiveArtifact = $artifact
  $packageOverride = @()
  if ($validateNetworkAccessDependencies) {
    $packageOverride = @($networkAccessDependencyManifest.packageOverrides | Where-Object name -eq $artifact.name)
  }
  if ($packageOverride.Count -gt 1) { throw "Duplicate package override: $($artifact.name)" }
  $packageRoot = Join-Path $dependencyCacheRoot 'packages'
  if ($packageOverride.Count -eq 1) {
    $effectiveArtifact = $packageOverride[0]
    $packageRoot = Join-Path $networkAccessDependencyCacheRoot 'package-overrides'
  }
  $source = Join-Path $packageRoot $effectiveArtifact.filename
  $destination = Join-Path (Join-Path $stagingRoot $effectiveArtifact.repository) $effectiveArtifact.filename
  Copy-Item -LiteralPath $source -Destination $destination
  $checksumLines.Add("$($effectiveArtifact.sha256)  $($effectiveArtifact.repository)/$($effectiveArtifact.filename)")
}
if ($validateNetworkAccessDependencies) {
  foreach ($artifact in $networkAccessDependencyManifest.artifacts) {
    if ($artifact.filename -notmatch '^[A-Za-z0-9._+~-]+\.apk$' -or
        $artifact.repository -notin @($dependencyManifest.repositories.id)) {
      throw "Unsafe network-access dependency: $($artifact.filename)"
    }
    $source = Join-Path (Join-Path $networkAccessDependencyCacheRoot 'packages') $artifact.filename
    $destination = Join-Path (Join-Path $stagingRoot $artifact.repository) $artifact.filename
    Copy-Item -LiteralPath $source -Destination $destination
    $checksumLines.Add("$($artifact.sha256)  $($artifact.repository)/$($artifact.filename)")
  }
}

$checksumsPath = Join-Path $stagingRoot 'SHA256SUMS'
$repositoriesPath = Join-Path $stagingRoot 'repositories'
$expectedPackagesPath = Join-Path $stagingRoot 'expected-packages.txt'
$utf8WithoutBom = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($checksumsPath, ($checksumLines -join "`n") + "`n", $utf8WithoutBom)
[IO.File]::WriteAllText($repositoriesPath, ($repositoryLines -join "`n") + "`n", $utf8WithoutBom)
$expectedPackageNames = @($dependencyManifest.artifacts.name)
if ($validateNetworkAccessDependencies) { $expectedPackageNames += @($networkAccessDependencyManifest.artifacts.name) }
[IO.File]::WriteAllText($expectedPackagesPath, ($expectedPackageNames -join "`n") + "`n", $utf8WithoutBom)
$guestRepositoryArguments = @($repositoryLines | ForEach-Object { "--repository '$_'" }) -join ' '
$dependencyInstallTargets = "'mwan3=2.12.0-r3'"
if ($validateNetworkAccessDependencies) {
  $dependencyInstallTargets += " 'ddns-scripts=2.8.3-r5' 'ddns-scripts-services=2.8.3-r5' 'wireguard-tools=1.0.20250521-r1' 'kmod-wireguard=6.12.94-r1'"
}

$arguments = [Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-Multi-Uplink-Dependencies',
  '-machine', $baseline.machine,
  '-m', [string]$baseline.memoryMiB,
  '-smp', [string]$baseline.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
  '-drive', "file=$resolvedImagePath,format=$($baseline.disk.format),if=$($baseline.disk.interface),snapshot=on",
  '-display', 'none',
  '-monitor', 'none',
  '-serial', "file:$serialLogPath"
)) {
  $arguments.Add($argument)
}
if ($ValidateUplinkRuntime) {
  $arguments.Add('-qmp')
  $arguments.Add("tcp:127.0.0.1:$qmpHostPort,server=on,wait=off")
}
if (-not $validateAnyControlService -and -not $ValidatePackageLifecycle) {
  $arguments.Add('-no-reboot')
}
foreach ($argument in @($topology.QemuArguments)) {
  $arguments.Add([string]$argument)
}

$sshArguments = @(
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=no',
  '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR',
  '-o', 'ConnectTimeout=2',
  '-o', 'ServerAliveInterval=5',
  '-o', 'ServerAliveCountMax=3',
  '-p', [string]$ManagementHostPort,
  'root@127.0.0.1'
)
$scpArguments = @(
  '-O',
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=no',
  '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR',
  '-o', 'ConnectTimeout=5',
  '-P', [string]$ManagementHostPort
)

function Wait-ForSsh {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($process.HasExited) {
      throw 'QEMU exited before SSH became available.'
    }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) {
      return
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "SSH did not become available within $TimeoutSeconds seconds."
}

function Invoke-Guest {
  param([Parameter(Mandatory)][string]$Command)

  $output = ((& ssh @sshArguments $Command 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) {
    throw "Guest command failed: $Command`n$output"
  }
  return $output
}

function Invoke-QmpSetLink {
  param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][bool]$Up
  )

  if (-not $ValidateUplinkRuntime -or -not $qmpHostPort) {
    throw 'QMP link control is not enabled.'
  }
  $client = [Net.Sockets.TcpClient]::new()
  $reader = $null
  $writer = $null
  try {
    $client.Connect([Net.IPAddress]::Loopback, $qmpHostPort)
    $stream = $client.GetStream()
    $stream.ReadTimeout = 5000
    $stream.WriteTimeout = 5000
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false), $false, 1024, $true)
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false), 1024, $true)
    $writer.NewLine = "`n"
    $writer.AutoFlush = $true

    $greeting = $reader.ReadLine() | ConvertFrom-Json -ErrorAction Stop
    if (-not $greeting.QMP) { throw 'QMP did not return a greeting.' }
    foreach ($request in @(
      [ordered]@{ execute = 'qmp_capabilities' },
      [ordered]@{ execute = 'set_link'; arguments = [ordered]@{ name = $Name; up = $Up } }
    )) {
      $writer.WriteLine(($request | ConvertTo-Json -Compress -Depth 4))
      do {
        $line = $reader.ReadLine()
        if ($null -eq $line) { throw 'QMP closed before returning a command result.' }
        $response = $line | ConvertFrom-Json -ErrorAction Stop
      } while (-not ($response.PSObject.Properties.Name -contains 'return') -and
        -not ($response.PSObject.Properties.Name -contains 'error'))
      if ($response.PSObject.Properties.Name -contains 'error') {
        throw "QMP rejected link control for '$Name': $($response.error.desc)"
      }
    }
    return "QMP set $Name up=$($Up.ToString().ToLowerInvariant())"
  } finally {
    if ($reader) { $reader.Dispose() }
    if ($writer) { $writer.Dispose() }
    $client.Dispose()
  }
}

function Get-GuestHash {
  param([Parameter(Mandatory)][string]$Path)

  $hash = Invoke-Guest -Command "sha256sum '$Path' | cut -d' ' -f1"
  if ($hash -notmatch '^[0-9a-f]{64}$') {
    throw "Invalid guest hash for $Path."
  }
  return $hash
}

function Invoke-Control {
  param(
    [Parameter(Mandatory)]$Request,
    [Parameter(Mandatory)][string]$Label
  )

  $json = $Request | ConvertTo-Json -Depth 10 -Compress
  [IO.File]::WriteAllText($controlRequestPath, $json, [Text.UTF8Encoding]::new($false))
  $copyOutput = (& scp @scpArguments $controlRequestPath 'root@127.0.0.1:/tmp/elysium-network-request.json' 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw "Could not upload the $Label network-control request: $copyOutput"
  }
  $responseText = Invoke-Guest -Command '/usr/sbin/elysium-networkd --request "$(cat /tmp/elysium-network-request.json)"'
  $responsePath = Join-Path $evidenceDirectory "$prefix-$Label.json"
  [IO.File]::WriteAllText($responsePath, $responseText, [Text.UTF8Encoding]::new($false))
  return $responseText | ConvertFrom-Json -ErrorAction Stop
}

function Invoke-Http {
  param(
    [Parameter(Mandatory)][ValidateSet('GET','POST')][string]$Method,
    [Parameter(Mandatory)][string]$Path,
    [string]$Body = '',
    [string]$ContentType,
    [string]$Cookie,
    [string]$CsrfToken,
    [string]$Origin
  )

  $headers = [Collections.Generic.List[string]]::new()
  $headers.Add('Host: 127.0.0.1')
  if ($ContentType) { $headers.Add("Content-Type: $ContentType") }
  if ($Cookie) { $headers.Add("Cookie: $Cookie") }
  if ($CsrfToken) { $headers.Add("X-Elysium-CSRF: $CsrfToken") }
  if ($Origin) { $headers.Add("Origin: $Origin") }
  $bodyBytes = [Text.Encoding]::UTF8.GetByteCount($Body)
  $headers.Add("Content-Length: $bodyBytes")
  $headers.Add('Connection: close')
  $rawRequest = "$Method $Path HTTP/1.1`r`n$($headers -join "`r`n")`r`n`r`n$Body"
  [IO.File]::WriteAllText($httpRequestPath, $rawRequest, [Text.UTF8Encoding]::new($false))
  $copyOutput = (& scp @scpArguments $httpRequestPath 'root@127.0.0.1:/tmp/elysium-http-request' 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) { throw "Could not upload the HTTP request for $Path`: $copyOutput" }
  $responseText = Invoke-Guest -Command 'nc 127.0.0.1 9080 < /tmp/elysium-http-request'
  $statusMatch = [regex]::Match($responseText, '^HTTP/1\.1\s+(\d{3})')
  if (-not $statusMatch.Success) { throw "Invalid HTTP response for $Path`: $responseText" }
  $parts = [regex]::Split($responseText, "\r?\n\r?\n", 2)
  if ($parts.Count -ne 2) { throw "HTTP response has no body for $Path." }
  $parsedBody = $parts[1] | ConvertFrom-Json -ErrorAction Stop
  return [pscustomobject]@{
    Status = [int]$statusMatch.Groups[1].Value
    Body = $parsedBody
    Raw = $responseText
  }
}

function Get-ConfigHashes {
  return [ordered]@{
    network = Get-GuestHash -Path '/etc/config/network'
    firewall = Get-GuestHash -Path '/etc/config/firewall'
    mwan3 = Get-GuestHash -Path '/etc/config/mwan3'
  }
}

function Assert-ConfigHashes {
  param(
    [Parameter(Mandatory)]$Expected,
    [Parameter(Mandatory)]$Actual,
    [Parameter(Mandatory)][string]$Label
  )

  foreach ($name in @('network', 'firewall', 'mwan3')) {
    if ($Expected[$name] -ne $Actual[$name]) {
      throw "$Label did not preserve the $name configuration."
    }
  }
}

function Get-HomeNetworkConfigHashes {
  return [ordered]@{
    network = Get-GuestHash -Path '/etc/config/network'
    dhcp = Get-GuestHash -Path '/etc/config/dhcp'
  }
}

function Assert-HomeNetworkConfigHashes {
  param(
    [Parameter(Mandatory)]$Expected,
    [Parameter(Mandatory)]$Actual,
    [Parameter(Mandatory)][string]$Label
  )

  foreach ($name in @('network', 'dhcp')) {
    if ($Expected[$name] -ne $Actual[$name]) {
      throw "$Label did not preserve the $name configuration."
    }
  }
}

function Get-NetworkAccessConfigHashes {
  return [ordered]@{
    network = Get-GuestHash -Path '/etc/config/network'
    firewall = Get-GuestHash -Path '/etc/config/firewall'
    ddns = Get-GuestHash -Path '/etc/config/ddns'
  }
}

function Assert-NetworkAccessConfigHashes {
  param(
    [Parameter(Mandatory)]$Expected,
    [Parameter(Mandatory)]$Actual,
    [Parameter(Mandatory)][string]$Label
  )

  foreach ($name in @('network', 'firewall', 'ddns')) {
    if ($Expected[$name] -ne $Actual[$name]) {
      throw "$Label did not preserve the $name configuration."
    }
  }
}

$process = $null
$runError = $null
$facts = [ordered]@{}
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
try {
  $startArguments = $arguments | ForEach-Object {
    if ($_ -match '[\s"]') {
      '"' + ($_ -replace '"', '\"') + '"'
    } else {
      $_
    }
  }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh

  $copyOutput = (& scp @scpArguments -r $stagingRoot "root@127.0.0.1:$guestRepositoryRoot" 2>&1) -join "`n"
  if ($LASTEXITCODE -eq 0) {
    $copyOutput += "`n" + ((& scp @scpArguments $productPackagePath "root@127.0.0.1:$guestProductPackage" 2>&1) -join "`n")
  }
  if ($LASTEXITCODE -eq 0 -and $ValidateControlService) {
    $copyOutput += "`n" + ((& scp @scpArguments $NetworkControlBinaryPath "root@127.0.0.1:$guestNetworkControlBinary" 2>&1) -join "`n")
  }
  [IO.File]::WriteAllText($copyLogPath, $copyOutput.Trim(), [Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'Failed to copy the frozen repositories or product fixture into the QEMU guest.'
  }

  $transferHashOutput = Invoke-Guest -Command "cd '$guestRepositoryRoot' && sha256sum -c SHA256SUMS"
  [IO.File]::WriteAllText($transferHashLogPath, $transferHashOutput, [Text.UTF8Encoding]::new($false))
  $expectedVerifiedFiles = $checksumLines.Count
  $verifiedFiles = @($transferHashOutput -split "`r?`n" | Where-Object { $_ -match ': OK$' }).Count
  if ($verifiedFiles -ne $expectedVerifiedFiles) {
    throw "Guest transfer hash verification covered $verifiedFiles of $expectedVerifiedFiles frozen files."
  }
  $guestProductHash = Invoke-Guest -Command "sha256sum '$guestProductPackage' | cut -d' ' -f1"
  if ($guestProductHash -ne $productPackageHash) {
    throw 'The product fixture changed during guest transfer.'
  }
  if ($ValidateControlService) {
    $guestNetworkControlHash = Invoke-Guest -Command "sha256sum '$guestNetworkControlBinary' | cut -d' ' -f1"
    if ($guestNetworkControlHash -ne $networkControlBinaryHash) {
      throw 'The current-source network-control binary changed during guest transfer.'
    }
  }

  $facts.release = Invoke-Guest -Command '. /etc/openwrt_release; printf "%s" "$DISTRIB_RELEASE"'
  $facts.kernel = Invoke-Guest -Command 'uname -r'
  $facts.apkVersion = Invoke-Guest -Command 'apk --version'
  $facts.trustedKeyCount = [int](Invoke-Guest -Command "find /etc/apk/keys -type f | wc -l")
  $facts.trustedKeyHashes = @((Invoke-Guest -Command "sha256sum /etc/apk/keys/*") -split "`r?`n")
  if ($facts.release -ne $profile.buildBaseline.release -or
      $facts.kernel -ne $profile.buildBaseline.kernel -or
      $facts.trustedKeyCount -lt 1) {
    throw 'The guest release, kernel, or trusted keyring does not match the frozen baseline.'
  }

  $negativeTrustOutput = (& ssh @sshArguments "mkdir -p /tmp/empty-apk-keys; apk add --simulate --no-network --keys-dir /tmp/empty-apk-keys --repositories-file /dev/null $guestRepositoryArguments $dependencyInstallTargets" 2>&1) -join "`n"
  $negativeTrustExitCode = $LASTEXITCODE
  [IO.File]::WriteAllText($negativeTrustLogPath, $negativeTrustOutput, [Text.UTF8Encoding]::new($false))
  if ($negativeTrustExitCode -eq 0 -or $negativeTrustOutput -notmatch 'UNTRUSTED signature') {
    throw 'The empty-keyring control did not fail specifically on repository trust.'
  }
  $facts.emptyKeyringRejected = $true

  $trustedVerifyOutput = (& ssh @sshArguments "apk add --simulate --no-network --repositories-file /dev/null $guestRepositoryArguments $dependencyInstallTargets" 2>&1) -join "`n"
  $trustedVerifyExitCode = $LASTEXITCODE
  [IO.File]::WriteAllText($trustedVerifyLogPath, $trustedVerifyOutput, [Text.UTF8Encoding]::new($false))
  if ($trustedVerifyExitCode -ne 0 -or $trustedVerifyOutput -match 'UNTRUSTED signature|(?m)^ERROR:') {
    throw 'The OpenWrt trusted keyring could not authenticate and resolve the frozen repositories.'
  }
  $facts.trustedRepositoryResolution = $true

  $installOutput = (& ssh @sshArguments "apk add --no-network --repositories-file /dev/null $guestRepositoryArguments $dependencyInstallTargets" 2>&1) -join "`n"
  $installExitCode = $LASTEXITCODE
  [IO.File]::WriteAllText($installLogPath, $installOutput, [Text.UTF8Encoding]::new($false))
  if ($installExitCode -ne 0 -or $installOutput -match 'UNTRUSTED signature|(?m)^ERROR:') {
    throw 'Trusted offline mwan3 installation failed.'
  }

  $installedProbe = @"
while IFS= read -r package; do
  apk info -e "`$package" >/dev/null 2>&1 || { echo "missing:`$package"; exit 1; }
done < '$guestRepositoryRoot/expected-packages.txt'
apk list --installed mwan3
test -x /etc/init.d/mwan3
test -f /etc/config/mwan3
if apk info -e ddns-scripts >/dev/null 2>&1; then test -x /etc/init.d/ddns; fi
if apk info -e wireguard-tools >/dev/null 2>&1; then wg --version; fi
"@
  $installedOutput = Invoke-Guest -Command $installedProbe
  if ($installedOutput -notmatch '(?m)^mwan3-2\.12\.0-r3\s') {
    throw 'The installed mwan3 version does not match the frozen version.'
  }
  $expectedPackageCount = [int]$dependencyManifest.packageCount + $(if ($validateNetworkAccessDependencies) { [int]$networkAccessDependencyManifest.additionalPackageCount } else { 0 })
  $facts.expectedPackagesInstalled = $expectedPackageCount
  $facts.trustedPackageCount = $expectedPackageCount
  $facts.mwan3Version = '2.12.0-r3'
  $facts.mwan3InitPresent = $true
  $facts.mwan3ConfigPresent = $true

  $productInstallOutput = (& ssh @sshArguments "apk add --no-network --allow-untrusted --repositories-file /dev/null $guestRepositoryArguments '$guestProductPackage'" 2>&1) -join "`n"
  $productInstallExitCode = $LASTEXITCODE
  [IO.File]::WriteAllText($productInstallLogPath, $productInstallOutput, [Text.UTF8Encoding]::new($false))
  if ($productInstallExitCode -ne 0) {
    throw 'The test-only product fixture could not be installed after the official dependency closure.'
  }
  if ($ValidatePackagedControlService) {
    $installedProductDependencies = Invoke-Guest -Command 'apk info --depends elysiumd'
    if ($installedProductDependencies -notmatch '(?m)^procd$' -or
        $installedProductDependencies -notmatch '(?m)^mwan3$') {
      throw 'The installed product package does not declare both procd and mwan3 dependencies.'
    }
    $facts.packagedRuntimeDependencies = @('procd', 'mwan3')
  }
  if ($validateNetworkAccessDependencies) {
    $installedProductDependencies = Invoke-Guest -Command 'apk info --depends elysiumd'
    $requiredInstalledDependencies = @('procd', 'mwan3', 'ddns-scripts', 'ddns-scripts-services', 'wireguard-tools', 'kmod-wireguard')
    foreach ($dependency in $requiredInstalledDependencies) {
      if ($installedProductDependencies -notmatch "(?m)^$([regex]::Escape($dependency))$") {
        throw "The installed product package is missing dependency $dependency."
      }
    }
    $facts.packagedRuntimeDependencies = $requiredInstalledDependencies
  }
  if ($ValidateControlService) {
    $null = Invoke-Guest -Command "cp '$guestNetworkControlBinary' /usr/sbin/elysium-networkd; chmod 755 /usr/sbin/elysium-networkd; sync; rm -f '$guestNetworkControlBinary'"
    $installedNetworkControlHash = Get-GuestHash -Path '/usr/sbin/elysium-networkd'
    if ($installedNetworkControlHash -ne $networkControlBinaryHash) {
      throw "The current-source network-control binary was not installed exactly: expected $networkControlBinaryHash, got $installedNetworkControlHash."
    }
  }

  $productProbe = 'apk info -e elysiumd; test "$(uci -q get elysiumd.main.enabled)" = 0; test "$(uci -q get elysiumd.main.network_control_enabled)" = 0; test "$(uci -q get elysiumd.main.network_gateway_enabled)" = 0; test "$(uci -q get elysiumd.main.authentication_enabled)" = 0; test "$(uci -q get elysiumd.main.secure_cookie)" = 0; test ! -e /etc/elysium/auth/admin.json; ! pidof elysiumd >/dev/null 2>&1; ! pidof elysium-networkd >/dev/null 2>&1; echo product-default-off=yes'
  $probeOutput = Invoke-Guest -Command $productProbe
  [IO.File]::WriteAllText($probeLogPath, $probeOutput, [Text.UTF8Encoding]::new($false))
  if ($probeOutput -notmatch '(?m)^product-default-off=yes$') {
    throw 'The product fixture was not disabled and stopped by default.'
  }
  $facts.productFixture = $productManifest.package.version
  $facts.productFixtureSha256 = $productPackageHash
  $facts.productSourceRevision = $productManifest.currentSource.revision
  $facts.productDefaultOff = $true
  if ($ValidatePackageLifecycle) {
    $facts.packageLifecycle = & (Join-Path $PSScriptRoot 'fixtures/Invoke-PackageLifecycleServiceGate.ps1') -ProjectRoot $projectRoot -EvidenceDirectory $evidenceDirectory -Prefix $prefix -InstalledFileReceiptPath $InstalledFileReceiptPath -CheckExecutionCapabilities:$ValidatePackageCapabilities -CheckNativeApplications:$ValidateNativeApplications -CheckNativeApplicationReview:$ValidateNativeApplicationReview -CheckNativeApplicationRuntime:$ValidateNativeApplicationRuntime -CheckPackageTaskList:$ValidatePackageTaskList -CheckHttpResources:$ValidateHttpResources
  }
  if ($ValidateControlService) {
    $facts.currentNetworkControl = [ordered]@{
      bytes = $networkControlBinary.Length
      sha256 = $networkControlBinaryHash
    }
  }

  if ($validateAuthenticatedHttp) {
    $refusedWithoutAuth = Invoke-Guest -Command "uci set elysiumd.main.enabled='1'; uci set elysiumd.main.network_control_enabled='1'; uci set elysiumd.main.network_gateway_enabled='1'; uci set elysiumd.main.authentication_enabled='0'; uci commit elysiumd; /etc/init.d/elysium-networkd restart; /etc/init.d/elysiumd restart >/tmp/elysium-no-auth-start.log 2>&1 || true; sleep 1; ! pidof elysiumd >/dev/null 2>&1 && echo refused"
    if ($refusedWithoutAuth -ne 'refused') {
      throw 'The packaged HTTP network gateway started without authentication.'
    }

    $testPassword = 'Elysium-Qemu-Stage1!'
    $credentialOutput = Invoke-Guest -Command "printf '%s\n%s\n' '$testPassword' '$testPassword' | ELYSIUMD_AUTH_CREDENTIAL=/etc/elysium/auth/admin.json /usr/sbin/elysiumd --create-admin-credential"
    if ($credentialOutput -notmatch '^administrator credential created at ') {
      throw 'The packaged credential generator did not create the administrator credential.'
    }
    $credentialMode = Invoke-Guest -Command "ls -l /etc/elysium/auth/admin.json | cut -c1-10"
    if ($credentialMode -ne '-rw-------') {
      throw "The administrator credential mode was not owner-only: $credentialMode"
    }
    $overwriteProbe = Invoke-Guest -Command "if printf '%s\n%s\n' '$testPassword' '$testPassword' | ELYSIUMD_AUTH_CREDENTIAL=/etc/elysium/auth/admin.json /usr/sbin/elysiumd --create-admin-credential >/tmp/elysium-credential-overwrite.log 2>&1; then exit 1; else echo refused; fi"
    if ($overwriteProbe -ne 'refused') {
      throw 'The credential generator did not refuse to overwrite an existing credential.'
    }

    $null = Invoke-Guest -Command "uci set elysiumd.main.authentication_enabled='1'; uci commit elysiumd; /etc/init.d/elysium-networkd restart; /etc/init.d/elysiumd restart"
    Start-Sleep -Seconds 1
    $health = Invoke-Http -Method GET -Path '/healthz'
    if ($health.Status -ne 200 -or -not $health.Body.authenticationEnabled -or -not $health.Body.networkGatewayEnabled -or $health.Body.readOnly) {
      throw 'Health did not report the authenticated network gateway.'
    }

    $unauthenticatedSystem = Invoke-Http -Method GET -Path '/api/v1/system/snapshot'
    $unauthenticatedStatus = Invoke-Http -Method GET -Path '/api/v1/system/status'
    $unauthenticatedNetwork = Invoke-Http -Method GET -Path '/api/v1/network/ports'
    if ($unauthenticatedSystem.Status -ne 401 -or $unauthenticatedStatus.Status -ne 401 -or $unauthenticatedNetwork.Status -ne 401) {
      throw 'Protected management reads were available without a session.'
    }

    $loginBody = [ordered]@{ username = 'Elysium'; password = $testPassword } | ConvertTo-Json -Compress
    $missingOrigin = Invoke-Http -Method POST -Path '/api/v1/auth/login' -Body $loginBody -ContentType 'application/json'
    if ($missingOrigin.Status -ne 403 -or $missingOrigin.Body.error -ne 'origin_rejected') {
      throw 'Login without a matching origin was not rejected.'
    }
    $wrongLoginBody = [ordered]@{ username = 'Elysium'; password = 'wrong-password' } | ConvertTo-Json -Compress
    $wrongLogin = Invoke-Http -Method POST -Path '/api/v1/auth/login' -Body $wrongLoginBody -ContentType 'application/json' -Origin 'http://127.0.0.1'
    if ($wrongLogin.Status -ne 401 -or $wrongLogin.Body.error -ne 'invalid_credentials') {
      throw 'Invalid credentials were not rejected.'
    }
    $login = Invoke-Http -Method POST -Path '/api/v1/auth/login' -Body $loginBody -ContentType 'application/json' -Origin 'http://127.0.0.1'
    $cookieMatch = [regex]::Match($login.Raw, '(?im)^Set-Cookie:\s*(elysium_session=[A-Za-z0-9_-]{43});')
    if ($login.Status -ne 200 -or -not $login.Body.authenticated -or
        $login.Body.username -ne 'Elysium' -or -not $cookieMatch.Success -or
        $login.Raw -notmatch '(?i)HttpOnly' -or $login.Raw -notmatch 'SameSite=Strict' -or
        $login.Body.PSObject.Properties.Name -contains 'sessionToken') {
      throw 'Successful login did not issue the expected protected browser session.'
    }
    $cookie = $cookieMatch.Groups[1].Value
    $csrfToken = [string]$login.Body.csrfToken
    if ($csrfToken -notmatch '^[A-Za-z0-9_-]{43}$') {
      throw 'Successful login did not issue a bounded CSRF token.'
    }
    $testPassword = $null
    $loginBody = $null

    if ($ValidatePackageRecovery) {
      $recovery = & (Join-Path $PSScriptRoot 'fixtures/Invoke-PackageRecoveryServiceGate.ps1') -ProjectRoot $projectRoot -EvidenceDirectory $evidenceDirectory -Prefix $prefix -Cookie $cookie -CsrfToken $csrfToken
      $cookie = $recovery.Cookie
      $csrfToken = $recovery.CsrfToken
      $facts.packageRecovery = $recovery.Facts
    } elseif ($ValidateSystemStatus) {
      $null = Invoke-Guest -Command "logger -p daemon.warn -t netifd 'password=elysium-status-secret address=192.0.2.99 device=/dev/sda'; sleep 1"
      $systemStatus = Invoke-Http -Method GET -Path '/api/v1/system/status' -Cookie $cookie
      $systemStatusJson = $systemStatus.Body | ConvertTo-Json -Depth 10 -Compress
      $statusRootFields = @($systemStatus.Body.PSObject.Properties.Name)
      $expectedStatusRootFields = @('schemaVersion', 'source', 'observedAtEpochSeconds', 'condition', 'summary', 'uptimeSeconds', 'checks', 'services', 'events')
      if ($systemStatus.Status -ne 200 -or
          $systemStatus.Body.schemaVersion -ne 1 -or
          $systemStatus.Body.source -ne 'openwrt' -or
          [long]$systemStatus.Body.observedAtEpochSeconds -le 0 -or
          $systemStatus.Body.condition -ne 'healthy' -or
          @($systemStatus.Body.checks).Count -ne 5 -or
          @($systemStatus.Body.services).Count -ne 7 -or
          @($statusRootFields | Where-Object { $_ -notin $expectedStatusRootFields }).Count -ne 0 -or
          @($expectedStatusRootFields | Where-Object { $_ -notin $statusRootFields }).Count -ne 0) {
        throw 'The authenticated system-status endpoint did not expose the bounded OpenWrt snapshot.'
      }
      $checkIds = @($systemStatus.Body.checks.id)
      if (@(@('memory', 'storage', 'load', 'network', 'services') | Where-Object { $_ -notin $checkIds }).Count -ne 0) {
        throw 'The system-status snapshot omitted a required user-facing check.'
      }
      $serviceIds = @($systemStatus.Body.services.id)
      if (@(@('network', 'dnsmasq', 'firewall', 'odhcpd', 'mwan3', 'ddns', 'elysium-networkd') | Where-Object { $_ -notin $serviceIds }).Count -ne 0 -or
          @($systemStatus.Body.services | Where-Object { $_.state -notin @('running', 'stopped', 'notInstalled', 'unknown') }).Count -ne 0) {
        throw 'The system-status snapshot did not preserve the fixed service catalog.'
      }
      if (@($systemStatus.Body.services | Where-Object { $_.essential -and $_.state -ne 'running' }).Count -ne 0) {
        throw 'A healthy OpenWrt guest did not report every essential service as running.'
      }
      $securityEvents = @($systemStatus.Body.events | Where-Object category -eq 'security')
      if ($securityEvents.Count -lt 1 -or
          $systemStatusJson.Contains('elysium-status-secret') -or
          $systemStatusJson.Contains('192.0.2.99') -or
          $systemStatusJson.Contains('/dev/sda') -or
          $statusRootFields -contains 'raw') {
        throw 'The system-status endpoint did not normalize and redact the injected diagnostic event.'
      }
      $statusWrite = Invoke-Http -Method POST -Path '/api/v1/system/status' -Body '{}' -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($statusWrite.Status -ne 405) {
        throw 'The read-only system-status endpoint accepted a write request.'
      }
      [IO.File]::WriteAllText($systemStatusTracePath, ($systemStatus.Body | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    } elseif ($ValidateNetworkAccess) {
      $accessBefore = Invoke-Http -Method GET -Path '/api/v1/network/access' -Cookie $cookie
      if ($accessBefore.Status -ne 200 -or $accessBefore.Body.schemaVersion -ne 1 -or
          $accessBefore.Body.source -ne 'openwrt' -or
          $accessBefore.Body.firewallProtection -ne 'standard') {
        throw 'The authenticated network-access endpoint did not expose the protected OpenWrt snapshot.'
      }

      $testDdnsSecret = 'elysium-qemu-test-token'
      $testPrivateKey = Invoke-Guest -Command 'wg genkey'
      $testPeerPublicKey = Invoke-Guest -Command 'wg genkey | wg pubkey'
      foreach ($key in @($testPrivateKey, $testPeerPublicKey)) {
        if ($key -notmatch '^[A-Za-z0-9+/]{43}=$') { throw 'WireGuard did not generate a valid test key.' }
      }
      $accessSettings = [ordered]@{
        routes = @([ordered]@{ id = 'route_lab'; label = '测试网络'; enabled = $true; destination = '192.168.50.0/24'; gateway = '192.168.1.2' })
        portForwards = @([ordered]@{ id = 'service_https'; label = '测试服务'; enabled = $true; protocol = 'tcp'; externalPort = 8443; internalAddress = '192.168.1.2'; internalPort = 443 })
        dynamicDns = @([ordered]@{ id = 'domain_home'; label = '测试域名'; enabled = $false; provider = 'cloudflare'; hostname = 'home.example.test'; username = 'token'; secret = [ordered]@{ mode = 'replace'; value = $testDdnsSecret } })
        vpn = @([ordered]@{ id = 'vpn_remote'; label = '测试加密连接'; enabled = $false; mode = 'remoteNetwork'; address = '10.10.0.2/32'; privateKey = [ordered]@{ mode = 'replace'; value = $testPrivateKey }; peerPublicKey = $testPeerPublicKey; peerPresharedKey = $null; endpointHost = '192.0.2.1'; endpointPort = 51820; allowedNetworks = @('10.20.0.0/24'); dnsServers = @('1.1.1.1') })
      }
      $accessBody = [ordered]@{ settings = $accessSettings } | ConvertTo-Json -Depth 12 -Compress
      $unsafeAccessBody = [ordered]@{ settings = $accessSettings; rawConfig = "set firewall.defaults.input='ACCEPT'" } | ConvertTo-Json -Depth 12 -Compress
      $missingAccessCsrf = Invoke-Http -Method POST -Path '/api/v1/network/access' -Body $accessBody -ContentType 'application/json' -Cookie $cookie -Origin 'http://127.0.0.1'
      if ($missingAccessCsrf.Status -ne 403 -or $missingAccessCsrf.Body.error -ne 'csrf_rejected') {
        throw 'An authenticated network-access write without CSRF was not rejected.'
      }
      $wrongAccessOrigin = Invoke-Http -Method POST -Path '/api/v1/network/access' -Body $accessBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://attacker.invalid'
      if ($wrongAccessOrigin.Status -ne 403 -or $wrongAccessOrigin.Body.error -ne 'origin_rejected') {
        throw 'A cross-origin network-access write was not rejected.'
      }
      $unsafeAccess = Invoke-Http -Method POST -Path '/api/v1/network/access' -Body $unsafeAccessBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($unsafeAccess.Status -ne 400 -or $unsafeAccess.Body.error -ne 'invalid_request') {
        throw 'The network-access gateway accepted raw configuration.'
      }

      $originalAccessHashes = Get-NetworkAccessConfigHashes
      $accessApply = Invoke-Http -Method POST -Path '/api/v1/network/access' -Body $accessBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($accessApply.Status -ne 200 -or $accessApply.Body.change.state -ne 'stabilizing' -or -not $accessApply.Body.change.canUndo) {
        $accessApplyCode = [string]$accessApply.Body.error
        $accessApplyMessage = [string]$accessApply.Body.message
        throw "The network-access request did not open the undo window: status=$($accessApply.Status), code=$accessApplyCode, message=$accessApplyMessage"
      }
      $accessTransactionId = [string]$accessApply.Body.change.transactionId
      $appliedAccessHashes = Get-NetworkAccessConfigHashes
      foreach ($name in @('network', 'firewall', 'ddns')) {
        if ($appliedAccessHashes[$name] -eq $originalAccessHashes[$name]) {
          throw "The network-access request did not change $name."
        }
      }
      $pendingAccessDocument = (Invoke-Guest -Command 'cat /etc/elysium/network-role-pending.json') | ConvertFrom-Json -ErrorAction Stop
      if ($pendingAccessDocument.configurationKind -ne 'networkAccessBundle') {
        throw "The pending plan did not record the network-access bundle kind: $($pendingAccessDocument.configurationKind)"
      }
      $accessSyntax = Invoke-Guest -Command "fw4 check; uci -q get firewall.ely_forward_service_https.elysium_managed; uci -q get ddns.ely_ddns_domain_home.elysium_managed; uci -q get network.ely_vpn_vpn_remote.elysium_managed"
      if (@($accessSyntax -split "`r?`n" | Where-Object { $_ -eq '1' }).Count -ne 3) {
        throw 'The applied firewall, dynamic-domain, or WireGuard sections were not owned and valid.'
      }
      $accessApplied = Invoke-Http -Method GET -Path '/api/v1/network/access' -Cookie $cookie
      $accessAppliedJson = $accessApplied.Body | ConvertTo-Json -Depth 12 -Compress
      if ($accessApplied.Status -ne 200 -or @($accessApplied.Body.routes).Count -ne 1 -or
          @($accessApplied.Body.portForwards).Count -ne 1 -or @($accessApplied.Body.dynamicDns).Count -ne 1 -or
          @($accessApplied.Body.vpn).Count -ne 1 -or -not $accessApplied.Body.dynamicDns[0].secretConfigured -or
          -not $accessApplied.Body.vpn[0].privateKeyConfigured -or
          $accessAppliedJson.Contains($testDdnsSecret) -or $accessAppliedJson.Contains($testPrivateKey)) {
        throw 'The applied network-access snapshot was incomplete or exposed a secret.'
      }
      $accessTrace = [ordered]@{ before = $accessBefore.Body; applied = $accessApplied.Body }
      [IO.File]::WriteAllText($networkAccessTracePath, ($accessTrace | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
      $accessUndo = Invoke-Http -Method POST -Path "/api/v1/network/change/$accessTransactionId/undo" -Body '{}' -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($accessUndo.Status -ne 200 -or $accessUndo.Body.change.state -ne 'reverted') {
        throw 'Authenticated undo did not revert the network-access transaction.'
      }
      Assert-NetworkAccessConfigHashes -Expected $originalAccessHashes -Actual (Get-NetworkAccessConfigHashes) -Label 'Network-access explicit undo'
      if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') {
        throw 'Explicit network-access undo did not clear the pending plan.'
      }
      $accessRestored = Invoke-Http -Method GET -Path '/api/v1/network/access' -Cookie $cookie
      if (($accessRestored.Body | ConvertTo-Json -Depth 12 -Compress) -ne ($accessBefore.Body | ConvertTo-Json -Depth 12 -Compress)) {
        throw 'The product API did not report the original network-access settings after undo.'
      }
      $testDdnsSecret = $null
      $testPrivateKey = $null
      $testPeerPublicKey = $null
      $accessBody = $null
      $unsafeAccessBody = $null
    } elseif ($ValidateHomeNetwork) {
      $homeBefore = Invoke-Http -Method GET -Path '/api/v1/network/home' -Cookie $cookie
      [IO.File]::WriteAllText($homeNetworkTracePath, ($homeBefore.Body | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
      if ($homeBefore.Status -ne 200 -or $homeBefore.Body.schemaVersion -ne 1 -or
          $homeBefore.Body.source -ne 'openwrt' -or
          -not $homeBefore.Body.settings.routerAddress -or
          [int]$homeBefore.Body.settings.prefixLength -lt 16 -or
          [int]$homeBefore.Body.settings.prefixLength -gt 30 -or
          $homeBefore.Body.settings.addressAssignment.mode -notin @('automatic', 'manual') -or
          $homeBefore.Body.settings.dns.mode -notin @('router', 'custom') -or
          $homeBefore.Body.settings.ipv6 -notin @('automatic', 'disabled')) {
        throw 'The authenticated home-network endpoint did not expose a valid OpenWrt snapshot.'
      }

      $homeSettings = [ordered]@{
        routerAddress = '192.168.1.1'
        prefixLength = 24
        addressAssignment = [ordered]@{
          mode = 'automatic'
          start = '192.168.1.20'
          end = '192.168.1.119'
          leaseHours = 24
        }
        dns = [ordered]@{ mode = 'custom'; servers = @('1.1.1.1', '8.8.8.8') }
        ipv6 = 'disabled'
      }
      $homeBody = [ordered]@{ settings = $homeSettings } | ConvertTo-Json -Depth 10 -Compress
      $unsafeHomeBody = [ordered]@{ settings = $homeSettings; rawConfig = 'dhcp.lan.ignore=1' } | ConvertTo-Json -Depth 10 -Compress
      $invalidHomeBody = [ordered]@{
        settings = [ordered]@{
          routerAddress = '8.8.8.1'
          prefixLength = 24
          addressAssignment = [ordered]@{ mode = 'manual' }
          dns = [ordered]@{ mode = 'router' }
          ipv6 = 'automatic'
        }
      } | ConvertTo-Json -Depth 10 -Compress

      $missingHomeCsrf = Invoke-Http -Method POST -Path '/api/v1/network/home' -Body $homeBody -ContentType 'application/json' -Cookie $cookie -Origin 'http://127.0.0.1'
      if ($missingHomeCsrf.Status -ne 403 -or $missingHomeCsrf.Body.error -ne 'csrf_rejected') {
        throw 'An authenticated home-network write without CSRF was not rejected.'
      }
      $wrongHomeOrigin = Invoke-Http -Method POST -Path '/api/v1/network/home' -Body $homeBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://attacker.invalid'
      if ($wrongHomeOrigin.Status -ne 403 -or $wrongHomeOrigin.Body.error -ne 'origin_rejected') {
        throw 'An authenticated cross-origin home-network write was not rejected.'
      }
      $unsafeHome = Invoke-Http -Method POST -Path '/api/v1/network/home' -Body $unsafeHomeBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($unsafeHome.Status -ne 400 -or $unsafeHome.Body.error -ne 'invalid_request') {
        throw 'The home-network gateway accepted raw configuration.'
      }
      $invalidHome = Invoke-Http -Method POST -Path '/api/v1/network/home' -Body $invalidHomeBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($invalidHome.Status -ne 400 -or $invalidHome.Body.error -ne 'invalid_request') {
        throw 'The home-network gateway accepted a public router address.'
      }

      $originalHomeHashes = Get-HomeNetworkConfigHashes
      $homeApply = Invoke-Http -Method POST -Path '/api/v1/network/home' -Body $homeBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($homeApply.Status -ne 200 -or $homeApply.Body.change.state -ne 'stabilizing' -or -not $homeApply.Body.change.canUndo) {
        $homeApplyCode = [string]$homeApply.Body.error
        $homeApplyMessage = [string]$homeApply.Body.message
        throw "The home-network request did not open the undo window: status=$($homeApply.Status), code=$homeApplyCode, message=$homeApplyMessage"
      }
      $homeTransactionId = [string]$homeApply.Body.change.transactionId
      $appliedHomeHashes = Get-HomeNetworkConfigHashes
      foreach ($name in @('network', 'dhcp')) {
        if ($appliedHomeHashes[$name] -eq $originalHomeHashes[$name]) {
          throw "The home-network request did not change $name."
        }
      }
      $pendingHomeDocument = (Invoke-Guest -Command 'cat /etc/elysium/network-role-pending.json') | ConvertFrom-Json -ErrorAction Stop
      if ($pendingHomeDocument.configurationKind -ne 'homeNetworkBundle') {
        throw "The pending plan did not record the home-network bundle kind: $($pendingHomeDocument.configurationKind)"
      }
      $homeApplied = Invoke-Http -Method GET -Path '/api/v1/network/home' -Cookie $cookie
      if ($homeApplied.Status -ne 200 -or
          $homeApplied.Body.settings.addressAssignment.start -ne '192.168.1.20' -or
          $homeApplied.Body.settings.addressAssignment.end -ne '192.168.1.119' -or
          $homeApplied.Body.settings.addressAssignment.leaseHours -ne 24 -or
          $homeApplied.Body.settings.dns.mode -ne 'custom' -or
          @($homeApplied.Body.settings.dns.servers).Count -ne 2 -or
          $homeApplied.Body.settings.ipv6 -ne 'disabled') {
        throw 'The applied home-network settings were not readable through the product API.'
      }
      $homeUndo = Invoke-Http -Method POST -Path "/api/v1/network/change/$homeTransactionId/undo" -Body '{}' -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($homeUndo.Status -ne 200 -or $homeUndo.Body.change.state -ne 'reverted') {
        throw 'Authenticated undo did not revert the home-network transaction.'
      }
      Assert-HomeNetworkConfigHashes -Expected $originalHomeHashes -Actual (Get-HomeNetworkConfigHashes) -Label 'Home-network explicit undo'
      if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') {
        throw 'Explicit home-network undo did not clear the pending plan.'
      }
      $homeRestored = Invoke-Http -Method GET -Path '/api/v1/network/home' -Cookie $cookie
      if ($homeRestored.Status -ne 200 -or
          ($homeRestored.Body.settings | ConvertTo-Json -Depth 10 -Compress) -ne ($homeBefore.Body.settings | ConvertTo-Json -Depth 10 -Compress)) {
        throw 'The product API did not report the original home-network settings after undo.'
      }
    } else {
    $inventoryResponse = Invoke-Http -Method GET -Path '/api/v1/network/ports' -Cookie $cookie
    $inventory = $inventoryResponse.Body
    if ($inventoryResponse.Status -ne 200 -or @($inventory.ports).Count -ne 3) {
      throw 'An authenticated session could not read the three-port inventory.'
    }
    $existingWanKernel = Invoke-Guest -Command "uci -q get network.wan.device"
    $existingWan = @($inventory.ports | Where-Object kernelName -eq $existingWanKernel)
    $additionalWan = @($inventory.ports | Where-Object { $_.kernelName -ne $existingWanKernel -and $_.kernelName -ne 'eth0' } | Select-Object -First 1)
    if ($existingWan.Count -ne 1 -or $additionalWan.Count -ne 1) {
      throw 'Could not select two isolated WAN ports for the authenticated gateway test.'
    }
    $roles = @($inventory.ports | ForEach-Object {
      [ordered]@{
        stableHardwareId = $_.hardwareId
        role = if ($_.kernelName -in @($existingWanKernel, $additionalWan[0].kernelName)) { 'WAN' } else { 'LAN' }
      }
    })
    $connections = @(
      [ordered]@{ stableHardwareId = $existingWan[0].hardwareId; connection = [ordered]@{ type = 'existingInterface'; interfaceName = 'wan' } },
      [ordered]@{ stableHardwareId = $additionalWan[0].hardwareId; connection = [ordered]@{ type = 'dhcp' } }
    )
    $policy = [ordered]@{ mode = 'failover'; orderedStableHardwareIds = @($existingWan[0].hardwareId, $additionalWan[0].hardwareId) }
    $applyDocument = [ordered]@{ roles = $roles; policy = $policy; connections = $connections }
    $applyBody = $applyDocument | ConvertTo-Json -Depth 10 -Compress
    $unsafeDocument = [ordered]@{ roles = $roles; policy = $policy; connections = $connections; rawConfig = 'network.wan.proto=dhcp' }
    $unsafeBody = $unsafeDocument | ConvertTo-Json -Depth 10 -Compress

    $missingCsrf = Invoke-Http -Method POST -Path '/api/v1/network/change/uplinks' -Body $applyBody -ContentType 'application/json' -Cookie $cookie -Origin 'http://127.0.0.1'
    if ($missingCsrf.Status -ne 403 -or $missingCsrf.Body.error -ne 'csrf_rejected') {
      throw 'An authenticated network write without CSRF was not rejected.'
    }
    $wrongOrigin = Invoke-Http -Method POST -Path '/api/v1/network/change/uplinks' -Body $applyBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://attacker.invalid'
    if ($wrongOrigin.Status -ne 403 -or $wrongOrigin.Body.error -ne 'origin_rejected') {
      throw 'An authenticated cross-origin network write was not rejected.'
    }
    $unsafe = Invoke-Http -Method POST -Path '/api/v1/network/change/uplinks' -Body $unsafeBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
    if ($unsafe.Status -ne 400 -or $unsafe.Body.error -ne 'invalid_request') {
      throw 'The authenticated multi-uplink gateway accepted raw configuration.'
    }

    $originalHashes = Get-ConfigHashes
    $apply = Invoke-Http -Method POST -Path '/api/v1/network/change/uplinks' -Body $applyBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
    if ($apply.Status -ne 200 -or $apply.Body.change.state -ne 'stabilizing' -or -not $apply.Body.change.canUndo) {
      $applyCode = [string]$apply.Body.error
      $applyMessage = [string]$apply.Body.message
      throw "The authenticated multi-uplink request did not open the undo window: status=$($apply.Status), code=$applyCode, message=$applyMessage"
    }
    $transactionId = [string]$apply.Body.change.transactionId
    $appliedHashes = Get-ConfigHashes
    foreach ($name in @('network', 'firewall', 'mwan3')) {
      if ($appliedHashes[$name] -eq $originalHashes[$name]) {
        throw "The authenticated multi-uplink request did not change $name."
      }
    }
    if ($ValidateUplinkRuntime) {
      $activeReconnectBody = [ordered]@{ stableHardwareId = $additionalWan[0].hardwareId } | ConvertTo-Json -Compress
      $activeReconnect = Invoke-Http -Method POST -Path '/api/v1/network/uplinks/reconnect' -Body $activeReconnectBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($activeReconnect.Status -ne 409 -or $activeReconnect.Body.error -ne 'network_change_rejected') {
        throw 'Manual reconnect was not blocked while a network configuration transaction was active.'
      }

      $saveDeadline = (Get-Date).AddSeconds(75)
      do {
        $saved = Invoke-Http -Method GET -Path '/api/v1/network/change' -Cookie $cookie
        if ($saved.Status -eq 200 -and $saved.Body.change.state -eq 'stabilizing' -and
            [int]$saved.Body.change.secondsRemaining -eq 0) {
          $saved = Invoke-Http -Method POST -Path "/api/v1/network/change/$transactionId/complete" -Body '{}' -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
        }
        if ($saved.Body.change.state -eq 'reverted') { break }
        if ($saved.Body.change.state -ne 'saved') { Start-Sleep -Milliseconds 500 }
      } while (($saved.Status -ne 200 -or $saved.Body.change.state -ne 'saved') -and (Get-Date) -lt $saveDeadline)
      if ($saved.Status -ne 200 -or $saved.Body.change.state -ne 'saved') {
        $savedState = [string]$saved.Body.change.state
        throw "The two-WAN configuration did not save automatically after its undo window: status=$($saved.Status), state=$savedState"
      }

      $runtimeBefore = Invoke-Http -Method GET -Path '/api/v1/network/uplinks' -Cookie $cookie
      if ($runtimeBefore.Status -ne 200 -or @($runtimeBefore.Body.uplinks).Count -ne 2) {
        throw 'The runtime endpoint did not expose exactly the two configured WAN lines.'
      }
      foreach ($line in @($runtimeBefore.Body.uplinks)) {
        if ($line.PSObject.Properties.Name -contains 'username' -or $line.PSObject.Properties.Name -contains 'password') {
          throw 'The runtime endpoint exposed a WAN credential field.'
        }
      }
      $additionalRuntime = @($runtimeBefore.Body.uplinks | Where-Object stableHardwareId -eq $additionalWan[0].hardwareId)
      $existingRuntime = @($runtimeBefore.Body.uplinks | Where-Object stableHardwareId -eq $existingWan[0].hardwareId)
      if ($additionalRuntime.Count -ne 1 -or $existingRuntime.Count -ne 1 -or -not $additionalRuntime[0].interfaceName) {
        throw 'The runtime endpoint did not preserve stable identities for both WAN lines.'
      }
      $networkdEnvironment = Invoke-Guest -Command "pid=`$(pidof elysium-networkd); tr '\000' '\n' < /proc/`$pid/environ | grep '^ELYSIUM_NETWORK_AUTO_RECONNECT='"
      if ($networkdEnvironment -ne 'ELYSIUM_NETWORK_AUTO_RECONNECT=1') {
        throw "The packaged network service did not enable automatic reconnect: $networkdEnvironment"
      }

      $unsafeReconnectBody = [ordered]@{ stableHardwareId = $additionalWan[0].hardwareId; command = 'reboot' } | ConvertTo-Json -Compress
      $unsafeReconnect = Invoke-Http -Method POST -Path '/api/v1/network/uplinks/reconnect' -Body $unsafeReconnectBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($unsafeReconnect.Status -ne 400 -or $unsafeReconnect.Body.error -ne 'invalid_request') {
        throw 'The reconnect endpoint accepted an extra raw command.'
      }

      $additionalIndex = [int]$additionalWan[0].kernelName.Substring(3)
      $qmpLinkName = "product$additionalIndex"
      $null = Invoke-QmpSetLink -Name $qmpLinkName -Up $false
      $disconnectDeadline = (Get-Date).AddSeconds(20)
      $disconnected = $null
      do {
        Start-Sleep -Milliseconds 500
        $runtimeDown = Invoke-Http -Method GET -Path '/api/v1/network/uplinks' -Cookie $cookie
        $disconnected = @($runtimeDown.Body.uplinks | Where-Object stableHardwareId -eq $additionalWan[0].hardwareId | Select-Object -First 1)
      } while (($disconnected.Count -ne 1 -or $disconnected[0].reason -ne 'cableDisconnected') -and (Get-Date) -lt $disconnectDeadline)
      if ($disconnected.Count -ne 1 -or $disconnected[0].reason -ne 'cableDisconnected' -or
          $disconnected[0].automaticReconnect.state -ne 'waitingForCable') {
        throw 'A physically disconnected WAN was not reported as waiting for its cable.'
      }
      $surviving = @($runtimeDown.Body.uplinks | Where-Object stableHardwareId -eq $existingWan[0].hardwareId)
      if ($surviving.Count -ne 1 -or $surviving[0].reason -eq 'cableDisconnected') {
        throw 'Disconnecting one WAN incorrectly marked the other WAN as physically disconnected.'
      }

      $additionalInterface = [string]$additionalRuntime[0].interfaceName
      $null = Invoke-Guest -Command "ubus call 'network.interface.$additionalInterface' down"
      $null = Invoke-Http -Method GET -Path '/api/v1/network/uplinks' -Cookie $cookie
      $null = Invoke-QmpSetLink -Name $qmpLinkName -Up $true
      $recoveryDeadline = (Get-Date).AddSeconds(40)
      $recovered = $null
      do {
        Start-Sleep -Milliseconds 500
        $runtimeRecovered = Invoke-Http -Method GET -Path '/api/v1/network/uplinks' -Cookie $cookie
        $recovered = @($runtimeRecovered.Body.uplinks | Where-Object stableHardwareId -eq $additionalWan[0].hardwareId | Select-Object -First 1)
      } while (($recovered.Count -ne 1 -or $recovered[0].state -ne 'online') -and (Get-Date) -lt $recoveryDeadline)
      $runtimeTrace = [ordered]@{
        beforeDisconnect = $runtimeBefore.Body
        afterDisconnect = $runtimeDown.Body
        afterRecoveryWait = $runtimeRecovered.Body
      }
      [IO.File]::WriteAllText($uplinkTracePath, ($runtimeTrace | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
      if ($recovered.Count -ne 1 -or $recovered[0].state -ne 'online') {
        $uplinkDiagnostic = Invoke-Guest -Command "printf '%s\n' '--- auto reconnect ---'; pid=`$(pidof elysium-networkd); tr '\000' '\n' < /proc/`$pid/environ | grep '^ELYSIUM_NETWORK_AUTO_RECONNECT='; printf '%s\n' '--- carrier ---'; cat '/sys/class/net/$($additionalWan[0].kernelName)/carrier'; printf '%s\n' '--- interface ---'; ubus call 'network.interface.$additionalInterface' status; printf '%s\n' '--- mwan3 ---'; /usr/sbin/mwan3 interfaces || true; printf '%s\n' '--- log ---'; logread | tail -n 120"
        [IO.File]::WriteAllText($uplinkDiagnosticPath, $uplinkDiagnostic, [Text.UTF8Encoding]::new($false))
        throw 'The reconnected cable did not return the WAN online through native or supplemental recovery.'
      }

      $attemptsBeforeManual = [int]$recovered[0].automaticReconnect.attempts
      $manualReconnect = Invoke-Http -Method POST -Path '/api/v1/network/uplinks/reconnect' -Body $activeReconnectBody -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      $manualLine = @($manualReconnect.Body.uplinks | Where-Object stableHardwareId -eq $additionalWan[0].hardwareId)
      if ($manualReconnect.Status -ne 200 -or $manualLine.Count -ne 1 -or
          [int]$manualLine[0].automaticReconnect.attempts -ne $attemptsBeforeManual) {
        throw 'A safe manual reconnect failed or was incorrectly counted as an automatic retry.'
      }
    } else {
      $undo = Invoke-Http -Method POST -Path "/api/v1/network/change/$transactionId/undo" -Body '{}' -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
      if ($undo.Status -ne 200 -or $undo.Body.change.state -ne 'reverted') {
        throw 'Authenticated undo did not revert the multi-uplink transaction.'
      }
      Assert-ConfigHashes -Expected $originalHashes -Actual (Get-ConfigHashes) -Label 'Authenticated explicit undo'
    }
    }

    $logout = Invoke-Http -Method POST -Path '/api/v1/auth/logout' -Body '{}' -ContentType 'application/json' -Cookie $cookie -CsrfToken $csrfToken -Origin 'http://127.0.0.1'
    if ($logout.Status -ne 200 -or $logout.Body.authenticated -or $logout.Raw -notmatch 'Max-Age=0') {
      throw 'Logout did not revoke and expire the browser session.'
    }
    $afterLogout = Invoke-Http -Method GET -Path '/api/v1/network/ports' -Cookie $cookie
    if ($afterLogout.Status -ne 401) {
      throw 'The logged-out session retained access to protected management data.'
    }

    $facts.authenticatedGateway = [ordered]@{
      refusedWithoutAuthentication = $true
      credentialMode = $credentialMode
      credentialOverwriteRejected = $true
      unauthenticatedReadsRejected = $true
      sameOriginLoginRequired = $true
      invalidCredentialRejected = $true
      httpOnlyCookie = $true
      csrfRequired = if ($readOnlyGatewayGate) { 'not requested' } else { $true }
      crossOriginWriteRejected = if ($readOnlyGatewayGate) { 'not requested' } else { $true }
      rawConfigurationRejected = if ($readOnlyGatewayGate) { 'not requested' } else { $true }
      wanRoleCount = if ($ValidateHomeNetwork -or $ValidateNetworkAccess -or $readOnlyGatewayGate) { 'not requested' } else { 2 }
      transactionState = if ($readOnlyGatewayGate) { 'not requested' } elseif ($ValidateNetworkAccess) { $accessApply.Body.change.state } elseif ($ValidateHomeNetwork) { $homeApply.Body.change.state } else { $apply.Body.change.state }
      undoState = if ($readOnlyGatewayGate) { 'not requested' } elseif ($ValidateNetworkAccess) { $accessUndo.Body.change.state } elseif ($ValidateHomeNetwork) { $homeUndo.Body.change.state } elseif ($ValidateUplinkRuntime) { 'not requested' } else { $undo.Body.change.state }
      configurationRestored = if ($readOnlyGatewayGate) { 'not requested' } elseif ($ValidateUplinkRuntime) { $false } else { $true }
      logoutRevokedSession = $true
    }
    if ($ValidateSystemStatus) {
      $facts.systemStatus = [ordered]@{
        source = $systemStatus.Body.source
        checkCount = @($systemStatus.Body.checks).Count
        serviceCount = @($systemStatus.Body.services).Count
        fixedServiceCatalog = $true
        normalizedEventCount = @($systemStatus.Body.events).Count
        injectedSecurityEventNormalized = $true
        rawLogExcluded = $true
        sensitiveValuesExcluded = $true
        writeRejected = $true
      }
    }
    if ($ValidateHomeNetwork) {
      $facts.homeNetwork = [ordered]@{
        source = $homeBefore.Body.source
        privateRouterAddressRequired = $true
        rawConfigurationRejected = $true
        csrfRequired = $true
        crossOriginWriteRejected = $true
        networkAndDhcpChanged = $true
        pendingConfigurationKind = $pendingHomeDocument.configurationKind
        appliedAddressRange = @($homeApplied.Body.settings.addressAssignment.start, $homeApplied.Body.settings.addressAssignment.end)
        appliedLeaseHours = [int]$homeApplied.Body.settings.addressAssignment.leaseHours
        appliedDnsServers = @($homeApplied.Body.settings.dns.servers)
        appliedIpv6Mode = $homeApplied.Body.settings.ipv6
        undoState = $homeUndo.Body.change.state
        exactConfigurationRestored = $true
      }
    }
    if ($ValidateNetworkAccess) {
      $facts.networkAccess = [ordered]@{
        standardFirewallProtection = $true
        rawConfigurationRejected = $true
        csrfRequired = $true
        crossOriginWriteRejected = $true
        officialDdnsAndWireGuardToolsPresent = $true
        networkFirewallAndDdnsChanged = $true
        pendingConfigurationKind = $pendingAccessDocument.configurationKind
        routes = @($accessApplied.Body.routes).Count
        portForwards = @($accessApplied.Body.portForwards).Count
        dynamicDnsProfiles = @($accessApplied.Body.dynamicDns).Count
        vpnProfiles = @($accessApplied.Body.vpn).Count
        secretsExcludedFromRead = $true
        firewallSyntaxValid = $true
        undoState = $accessUndo.Body.change.state
        exactConfigurationRestored = $true
      }
    }
    if ($ValidateUplinkRuntime) {
      $facts.uplinkRuntime = [ordered]@{
        configuredWanCount = 2
        stableIdentityPreserved = $true
        credentialsExcluded = $true
        rawCommandRejected = $true
        reconnectBlockedDuringTransaction = $true
        savedWithoutSecondConfirmation = $true
        disconnectedReason = $disconnected[0].reason
        survivingWanRemainedPresent = $true
        automaticReconnectAttempts = [int]$recovered[0].automaticReconnect.attempts
        recoveryPath = if ([int]$recovered[0].automaticReconnect.attempts -gt 0) { 'elysiumSupplementalRetry' } else { 'openwrtNativeRecovery' }
        recoveredState = $recovered[0].state
        manualReconnect = 'accepted'
        manualReconnectCountedAsAutomatic = $false
      }
    }
  }

  if ($validateAnyControlService -and -not $validateAuthenticatedHttp) {
    $null = Invoke-Guest -Command "uci set elysiumd.main.enabled='1'; uci set elysiumd.main.network_control_enabled='1'; uci commit elysiumd; /etc/init.d/elysiumd restart; /etc/init.d/elysium-networkd restart"
    Start-Sleep -Seconds 1

    $inventory = (Invoke-Guest -Command 'wget -qO- http://127.0.0.1:9080/api/v1/network/ports') | ConvertFrom-Json -ErrorAction Stop
    if (@($inventory.ports).Count -ne 3) {
      throw 'The formal multi-uplink gate expected a three-port inventory.'
    }
    $existingWanKernel = Invoke-Guest -Command "uci -q get network.wan.device"
    $existingWan = @($inventory.ports | Where-Object kernelName -eq $existingWanKernel)
    $additionalWan = @($inventory.ports | Where-Object { $_.kernelName -ne $existingWanKernel -and $_.kernelName -ne 'eth0' } | Select-Object -First 1)
    if ($existingWan.Count -ne 1 -or $additionalWan.Count -ne 1) {
      throw 'Could not map the existing and additional WAN ports from stable hardware inventory.'
    }

    $roles = @($inventory.ports | ForEach-Object {
      [ordered]@{
        stableHardwareId = $_.hardwareId
        role = if ($_.kernelName -in @($existingWanKernel, $additionalWan[0].kernelName)) { 'WAN' } else { 'LAN' }
      }
    })
    $connections = @(
      [ordered]@{
        stableHardwareId = $existingWan[0].hardwareId
        connection = [ordered]@{ type = 'existingInterface'; interfaceName = 'wan' }
      },
      [ordered]@{
        stableHardwareId = $additionalWan[0].hardwareId
        connection = [ordered]@{ type = 'dhcp' }
      }
    )
    $failoverPolicy = [ordered]@{
      mode = 'failover'
      orderedStableHardwareIds = @($existingWan[0].hardwareId, $additionalWan[0].hardwareId)
    }
    $balancedPolicy = [ordered]@{
      mode = 'loadBalance'
      uplinks = @(
        [ordered]@{ stableHardwareId = $existingWan[0].hardwareId; weight = 3 },
        [ordered]@{ stableHardwareId = $additionalWan[0].hardwareId; weight = 1 }
      )
    }
    $newApplyRequest = {
      param([string]$TransactionId, $Policy, [int]$Window = 60)
      return [ordered]@{
        operation = 'applyUplinks'
        transactionId = $TransactionId
        confirmationWindowSeconds = $Window
        roles = $roles
        policy = $Policy
        connections = $connections
      }
    }

    $rawRequest = [ordered]@{
      operation = 'applyUplinks'
      transactionId = 'formal-raw-rejected'
      confirmationWindowSeconds = 60
      roles = $roles
      policy = $failoverPolicy
      connections = $connections
      uci = 'network.wan.proto=dhcp'
    }
    $rawResponse = Invoke-Control -Request $rawRequest -Label 'raw-rejected'
    if ($rawResponse.ok -or $rawResponse.error.code -ne 'invalidRequest') {
      throw 'The formal multi-uplink service accepted raw UCI-shaped input.'
    }

    $originalHashes = Get-ConfigHashes
    $undoApply = Invoke-Control -Request (& $newApplyRequest 'formal-multi-undo' $failoverPolicy 60) -Label 'apply-undo'
    if (-not $undoApply.ok -or $undoApply.transaction.state -ne 'AwaitingConfirmation') {
      throw 'The formal failover request did not enter its confirmation window.'
    }
    $appliedHashes = Get-ConfigHashes
    foreach ($name in @('network', 'firewall', 'mwan3')) {
      if ($appliedHashes[$name] -eq $originalHashes[$name]) {
        throw "The formal failover request did not change $name."
      }
    }
    $pendingDocument = (Invoke-Guest -Command 'cat /etc/elysium/network-role-pending.json') | ConvertFrom-Json -ErrorAction Stop
    $pendingKind = $pendingDocument.configurationKind
    if ($pendingKind -ne 'multiUplinkBundle') {
      throw "The pending plan did not record the multi-uplink bundle kind: $pendingKind"
    }
    $undo = Invoke-Control -Request ([ordered]@{ operation = 'undo'; transactionId = 'formal-multi-undo' }) -Label 'undo'
    if (-not $undo.ok -or $undo.transaction.state -ne 'RolledBack') {
      throw 'The formal multi-uplink request did not roll back on explicit undo.'
    }
    Assert-ConfigHashes -Expected $originalHashes -Actual (Get-ConfigHashes) -Label 'Explicit undo'
    if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') {
      throw 'Explicit multi-uplink undo did not clear the pending role plan.'
    }

    $restartApply = Invoke-Control -Request (& $newApplyRequest 'formal-multi-restart' $balancedPolicy 90) -Label 'apply-restart'
    if (-not $restartApply.ok -or $restartApply.transaction.state -ne 'AwaitingConfirmation') {
      throw 'The formal load-balance request did not enter its confirmation window.'
    }
    $oldBootId = Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id'
    & ssh @sshArguments 'reboot' 2>$null
    Start-Sleep -Seconds 3
    Wait-ForSsh
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
      $newBootId = Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id'
      if ($newBootId -ne $oldBootId) { break }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    if ($newBootId -eq $oldBootId) {
      throw 'The formal multi-uplink recovery reboot did not produce a new boot ID.'
    }
    $deadline = (Get-Date).AddSeconds(30)
    $restartStatus = $null
    do {
      try {
        $restartStatus = Invoke-Control -Request ([ordered]@{ operation = 'status' }) -Label 'status-after-restart'
      } catch {
        Start-Sleep -Milliseconds 500
      }
      if ($restartStatus -and $restartStatus.ok -and $restartStatus.transaction.state -eq 'RolledBack') { break }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    if (-not $restartStatus -or -not $restartStatus.ok -or $restartStatus.transaction.state -ne 'RolledBack') {
      throw 'The formal service did not report a rolled-back multi-uplink transaction after restart.'
    }
    Assert-ConfigHashes -Expected $originalHashes -Actual (Get-ConfigHashes) -Label 'Startup recovery'
    if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') {
      throw 'Startup multi-uplink recovery did not clear the pending role plan.'
    }

    $confirmApply = Invoke-Control -Request (& $newApplyRequest 'formal-multi-confirm' $balancedPolicy 60) -Label 'apply-confirm'
    if (-not $confirmApply.ok -or $confirmApply.transaction.state -ne 'AwaitingConfirmation') {
      throw 'The final formal load-balance request did not enter its confirmation window.'
    }
    $confirmed = Invoke-Control -Request ([ordered]@{ operation = 'confirm'; transactionId = 'formal-multi-confirm' }) -Label 'confirm'
    if (-not $confirmed.ok -or $confirmed.transaction.state -ne 'Committed') {
      throw 'The formal multi-uplink request was not committed.'
    }
    $rolePlanDocument = (Invoke-Guest -Command 'latest="$(ls -1 /etc/elysium/network-role-state.d/role-plan-*.json | tail -n 1)"; cat "$latest"') | ConvertFrom-Json -ErrorAction Stop
    $wanRoleCount = @($rolePlanDocument.assignments | Where-Object role -eq 'WAN').Count
    if ($wanRoleCount -ne 2) {
      throw "The committed role state did not publish exactly two WAN ports: $wanRoleCount"
    }
    $confirmedHashes = Get-ConfigHashes
    foreach ($name in @('network', 'firewall', 'mwan3')) {
      if ($confirmedHashes[$name] -eq $originalHashes[$name]) {
        throw "The committed formal multi-uplink configuration did not retain $name."
      }
    }

    $facts.controlService = [ordered]@{
      rawConfigurationRejected = $true
      existingWanKernel = $existingWanKernel
      additionalWanKernel = $additionalWan[0].kernelName
      pendingConfigurationKind = $pendingKind
      explicitUndoState = $undo.transaction.state
      restartRecoveryState = $restartStatus.transaction.state
      committedState = $confirmed.transaction.state
      committedWanRoleCount = $wanRoleCount
      originalHashes = $originalHashes
      confirmedHashes = $confirmedHashes
      bootIdBefore = $oldBootId
      bootIdAfter = $newBootId
    }
  }
} catch {
  $runError = $_.Exception.Message
  if ($ValidatePackageLifecycle -and $process -and !$process.HasExited) {
    try {
      $diagnostic = Invoke-Guest -Command 'logread -e elysiumd; ubus call service list ''{"name":"elysiumd","verbose":true}''; ls -ldn /etc/elysium/*; true'
      [IO.File]::WriteAllText((Join-Path $evidenceDirectory "$prefix-lifecycle-diagnostic.txt"), $diagnostic, [Text.UTF8Encoding]::new($false))
    } catch {}
  }
} finally {
  if ($ValidateUplinkRuntime -and $process -and -not $process.HasExited) {
    try {
      $null = Invoke-QmpSetLink -Name 'product0' -Up $true
      $null = Invoke-QmpSetLink -Name 'product1' -Up $true
      $null = Invoke-QmpSetLink -Name 'product2' -Up $true
    } catch {
      if (-not $runError) { $runError = "Could not restore QEMU link state: $($_.Exception.Message)" }
    }
  }
  if ($process -and -not $process.HasExited) {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    $null = $process.WaitForExit(10000)
  }
}

$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($baseImageHashAfter -ne $baseImageHashBefore -and -not $runError) {
  $runError = 'The official OpenWrt base image changed during validation.'
}

$result = [ordered]@{
  validation = if ($ValidatePackageLifecycle) { 'PACKAGE-LIFECYCLE-QEMU-001' } elseif ($ValidatePackageRecovery) { 'PACKAGE-RECOVERY-SERVICE-QEMU-001' } elseif ($ValidateSystemStatus) { 'SYS-STATUS-QEMU-001' } elseif ($ValidateNetworkAccess) { 'NET-ACCESS-QEMU-001' } elseif ($ValidateHomeNetwork) { 'NET-HOME-NETWORK-QEMU-001' } elseif ($ValidateUplinkRuntime) { 'NET-UPLINK-RUNTIME-QEMU-001' } elseif ($ValidateAuthenticatedGateway) { 'AUTH-NETWORK-GATEWAY-QEMU-001' } elseif ($ValidatePackagedControlService) { 'NET-MULTI-WAN-PACKAGE-QEMU-001' } elseif ($ValidateControlService) { 'NET-MULTI-WAN-CONTROL-QEMU-001' } else { 'NET-MULTI-WAN-DEPS-QEMU-001' }
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  sourceRevision = $sourceRevision
  productPackage = [ordered]@{
    filename = $productPackage.Name
    bytes = $productPackage.Length
    sha256 = $productPackageHash
    sourceRevision = $productManifest.currentSource.revision
  }
  dependencies = [ordered]@{
    release = $dependencyManifest.openWrtRelease
    kernelAbi = $dependencyManifest.kernelAbi
    packageCount = [int]$dependencyManifest.packageCount + $(if ($validateNetworkAccessDependencies) { [int]$networkAccessDependencyManifest.additionalPackageCount } else { 0 })
    totalBytes = [long]$dependencyManifest.totalBytes + $(if ($validateNetworkAccessDependencies) { [long]$networkAccessDependencyManifest.additionalTotalBytes + $networkAccessOverrideByteDelta } else { 0 })
    mwan3Version = '2.12.0-r3'
  }
  facts = $facts
  isolation = [ordered]@{
    testOnly = $true
    temporaryDiskSnapshot = $true
    restrictedNetworkCount = 3
    managementBindAddress = '127.0.0.1'
    managementHostPort = $ManagementHostPort
    qmpBindAddress = if ($ValidateUplinkRuntime) { '127.0.0.1' } else { $null }
    qmpHostPort = $qmpHostPort
    baseImageHashBefore = $baseImageHashBefore
    baseImageHashAfter = $baseImageHashAfter
    baseImageUnmodified = $baseImageHashAfter -eq $baseImageHashBefore
    realDeviceChanged = $false
  }
  evidence = [ordered]@{
    serialLog = $serialLogPath
    qemuErrorLog = $qemuErrorPath
    transferLog = $copyLogPath
    transferHashes = $transferHashLogPath
    emptyKeyring = $negativeTrustLogPath
    trustedVerification = $trustedVerifyLogPath
    dependencyInstall = $installLogPath
    productInstall = $productInstallLogPath
    probe = $probeLogPath
    httpRequest = if ($validateAuthenticatedHttp -or $ValidatePackageLifecycle) { $httpRequestPath } else { $null }
    homeNetworkTrace = if ($ValidateHomeNetwork -and (Test-Path -LiteralPath $homeNetworkTracePath -PathType Leaf)) { $homeNetworkTracePath } else { $null }
    networkAccessTrace = if ($ValidateNetworkAccess -and (Test-Path -LiteralPath $networkAccessTracePath -PathType Leaf)) { $networkAccessTracePath } else { $null }
    systemStatusTrace = if ($ValidateSystemStatus -and (Test-Path -LiteralPath $systemStatusTracePath -PathType Leaf)) { $systemStatusTracePath } else { $null }
    uplinkTrace = if ($ValidateUplinkRuntime) { $uplinkTracePath } else { $null }
    uplinkDiagnostic = if ($ValidateUplinkRuntime -and (Test-Path -LiteralPath $uplinkDiagnosticPath -PathType Leaf)) { $uplinkDiagnosticPath } else { $null }
    staging = $stagingRoot
  }
  error = $runError
}
[IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
if ($runError) {
  throw "$runError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $result.validation
  SourceRevision = $sourceRevision
  OfficialPackagesVerified = $facts.trustedPackageCount
  EmptyKeyringRejected = $facts.emptyKeyringRejected
  Mwan3 = $facts.mwan3Version
  ProductFixture = $facts.productFixture
  ProductDefaultOff = $facts.productDefaultOff
  ControlService = if ($validateAnyControlService) { 'PASS' } else { 'not requested' }
  AuthenticatedGateway = if ($validateAuthenticatedHttp) { 'PASS' } else { 'not requested' }
  UplinkRuntime = if ($ValidateUplinkRuntime) { 'PASS' } else { 'not requested' }
  HomeNetwork = if ($ValidateHomeNetwork) { 'PASS' } else { 'not requested' }
  NetworkAccess = if ($ValidateNetworkAccess) { 'PASS' } else { 'not requested' }
  PackageRecovery = if ($ValidatePackageRecovery) { 'PASS' } else { 'not requested' }
  SystemStatus = if ($ValidateSystemStatus) { 'PASS' } else { 'not requested' }
  BaseImageUnmodified = $result.isolation.baseImageUnmodified
  Evidence = $resultPath
  Result = 'PASS'
}
