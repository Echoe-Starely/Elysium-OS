[CmdletBinding()]
param(
  [string]$CandidateProbePath,
  [string]$TransactionProbePath,
  [string]$DependencyManifestPath,
  [string]$DependencyCacheDirectory,
  [string]$ImagePath,
  [string]$RuntimePath,
  [ValidateRange(60, 300)]
  [int]$TimeoutSeconds = 120,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$topologyPath = Join-Path $PSScriptRoot 'product-network-topology.json'
$initPath = Join-Path $PSScriptRoot 'fixtures\elysium-multi-uplink-recovery.init'
$prepareDependenciesPath = Join-Path $projectRoot 'platform\openwrt\tools\Prepare-MultiUplinkDependencies.ps1'
$buildCandidateProbePath = Join-Path $projectRoot 'platform\openwrt\tools\Build-OpenWrtMultiUplinkCandidateProbe.ps1'
$buildTransactionProbePath = Join-Path $projectRoot 'platform\openwrt\tools\Build-OpenWrtMultiUplinkTransactionProbe.ps1'
$stateRoot = '/etc/elysium-test/multi-uplink-transaction'
$candidateDirectory = '/etc/elysium-test/multi-uplink-candidate'
$guestRepositoryRoot = '/etc/elysium-test/multi-uplink-repositories'
$guestCandidateProbePath = '/usr/sbin/openwrt-multi-uplink-candidate-probe'
$guestTransactionProbePath = '/usr/sbin/openwrt-multi-uplink-transaction-probe'

if (-not $CandidateProbePath) {
  $CandidateProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-multi-uplink-candidate-probe'
}
if (-not $TransactionProbePath) {
  $TransactionProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-multi-uplink-transaction-probe'
}
if (-not $DependencyManifestPath) {
  $DependencyManifestPath = Join-Path $projectRoot 'platform\openwrt\profiles\multi-uplink-artifacts.json'
}
if (-not $DependencyCacheDirectory) {
  $DependencyCacheDirectory = Join-Path $projectRoot '.tmp\openwrt-dependencies\multi-uplink'
}

$sourceRevision = (& git -C $projectRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the committed source revision.' }
& git -C $projectRoot diff --quiet HEAD -- crates/elysiumd/src/network_role_executor.rs crates/elysiumd/src/openwrt_multi_uplink_transaction.rs crates/elysiumd/examples/openwrt-multi-uplink-candidate-probe.rs crates/elysiumd/examples/openwrt-multi-uplink-transaction-probe.rs platform/openwrt/tools/Build-OpenWrtMultiUplinkCandidateProbe.ps1 platform/openwrt/tools/Build-OpenWrtMultiUplinkTransactionProbe.ps1 Infrastructure/Qemu/Test-QemuMultiUplinkTransactionRecovery.ps1 Infrastructure/Qemu/fixtures/elysium-multi-uplink-recovery.init
if ($LASTEXITCODE -ne 0) { throw 'The multi-uplink recovery matrix inputs differ from the committed source.' }

$candidateBuild = & $buildCandidateProbePath
$transactionBuild = & $buildTransactionProbePath
$candidateProbeFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CandidateProbePath)
$transactionProbeFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TransactionProbePath)

function Assert-ProbeChecksum {
  param([string]$Path, [string]$Name, [string]$ExpectedBuildHash)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf) -or -not (Test-Path -LiteralPath "$Path.sha256" -PathType Leaf)) {
    throw "Required test probe is missing: $Path"
  }
  $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual -ne $ExpectedBuildHash -or
      (Get-Content -LiteralPath "$Path.sha256" -Raw -Encoding ASCII).Trim() -ne "$actual  $Name") {
    throw "$Name does not match its freshly built checksum."
  }
  return $actual
}

$candidateProbeHash = Assert-ProbeChecksum -Path $candidateProbeFile -Name 'openwrt-multi-uplink-candidate-probe' -ExpectedBuildHash $candidateBuild.SHA256
$transactionProbeHash = Assert-ProbeChecksum -Path $transactionProbeFile -Name 'openwrt-multi-uplink-transaction-probe' -ExpectedBuildHash $transactionBuild.SHA256
$candidateProbeBytes = (Get-Item -LiteralPath $candidateProbeFile).Length
$transactionProbeBytes = (Get-Item -LiteralPath $transactionProbeFile).Length

$dependencyManifestFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyManifestPath)
$dependencyCacheRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DependencyCacheDirectory)
$dependencyManifest = Get-Content -LiteralPath $dependencyManifestFile -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$dependencyResult = & $prepareDependenciesPath -CacheDirectory $dependencyCacheRoot
if (-not $dependencyResult.HashesVerified -or $dependencyResult.PackageCount -ne 50 -or $dependencyResult.PackageVersion -ne '2.12.0-r3') {
  throw 'The frozen multi-uplink dependency cache did not pass host verification.'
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
if (-not $runtime -or -not $runtime.Firmware -or -not $runtime.QemuImg) {
  throw 'QEMU, qemu-img, and x86-64 UEFI firmware are required.'
}
foreach ($requiredFile in @($resolvedImagePath, $initPath)) {
  if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
    throw "Required multi-uplink recovery input is missing: $requiredFile"
  }
}
foreach ($client in @('ssh', 'scp')) {
  if (-not (Get-Command $client -ErrorAction SilentlyContinue)) { throw "The OpenSSH '$client' client is required." }
}

function Get-FreeLoopbackPort {
  $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
  try {
    $listener.Start()
    return ([Net.IPEndPoint]$listener.LocalEndpoint).Port
  } finally { $listener.Stop() }
}
if (-not $ManagementHostPort) { $ManagementHostPort = Get-FreeLoopbackPort }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount 3 -ConfigurationPath $topologyPath -EnableLocalManagement -ManagementHostPort $ManagementHostPort
if (@($topology.Networks | Where-Object HasManagementForwarding).Count -ne 1) {
  throw 'Expected exactly one loopback-only management forwarding.'
}
$healthTargets = @([string]$topology.Networks[1].HostAddress, [string]$topology.Networks[2].HostAddress)
$healthTargetText = $healthTargets -join ' '

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = "multi-uplink-transaction-recovery-qemu-$timestamp"
$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
$safeRunRoot = [IO.Path]::GetFullPath((Join-Path $projectRoot '.tmp\qemu\multi-uplink-recovery-runs'))
$runDirectory = [IO.Path]::GetFullPath((Join-Path $safeRunRoot "$timestamp-$PID"))
$safePrefix = $safeRunRoot.TrimEnd('\') + '\'
if (-not $runDirectory.StartsWith($safePrefix, [StringComparison]::OrdinalIgnoreCase)) {
  throw 'Resolved recovery matrix directory escaped the project temporary root.'
}
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
$overlayPath = Join-Path $runDirectory 'multi-uplink-recovery-overlay.qcow2'
$overlayCheckPath = Join-Path $runDirectory 'overlay-check.txt'
$stagingRoot = Join-Path $runDirectory 'repositories'
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$transferLogPath = Join-Path $evidenceDirectory "$prefix-transfer.txt"
$installLogPath = Join-Path $evidenceDirectory "$prefix-apk-add.txt"
$candidateLogPath = Join-Path $evidenceDirectory "$prefix-candidate.json"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"
$utf8WithoutBom = [Text.UTF8Encoding]::new($false)

& $runtime.QemuImg create -f qcow2 -F $baseline.disk.format -b $resolvedImagePath $overlayPath
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $overlayPath -PathType Leaf)) {
  throw 'Could not create the dedicated multi-uplink recovery overlay.'
}
$overlayInfoJson = (& $runtime.QemuImg info --output=json $overlayPath 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0) { throw "Could not inspect the recovery overlay: $overlayInfoJson" }
$overlayInfo = $overlayInfoJson | ConvertFrom-Json -ErrorAction Stop
if ($overlayInfo.format -ne 'qcow2' -or -not $overlayInfo.'backing-filename') {
  throw 'The recovery disk is not a QCOW2 overlay with a backing image.'
}
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()

New-Item -ItemType Directory -Path $stagingRoot -Force | Out-Null
$checksumLines = [Collections.Generic.List[string]]::new()
$repositoryLines = [Collections.Generic.List[string]]::new()
foreach ($repository in $dependencyManifest.repositories) {
  if ($repository.id -notmatch '^[a-z0-9-]+$') { throw "Unsafe repository id: $($repository.id)" }
  $repositoryDirectory = Join-Path $stagingRoot $repository.id
  New-Item -ItemType Directory -Path $repositoryDirectory -Force | Out-Null
  $repositoryLines.Add("file://$guestRepositoryRoot/$($repository.id)/packages.adb")
  $repositoryFiles = @(
    [pscustomobject]@{ Spec = $repository.index; Destination = 'packages.adb' },
    [pscustomobject]@{ Spec = $repository.signatureAsc; Destination = 'packages.adb.asc' }
  )
  if ($null -ne $repository.signatureSig) {
    $repositoryFiles += [pscustomobject]@{ Spec = $repository.signatureSig; Destination = 'packages.adb.sig' }
  }
  foreach ($repositoryFile in $repositoryFiles) {
    $source = Join-Path (Join-Path $dependencyCacheRoot 'indexes') $repositoryFile.Spec.localFilename
    $destination = Join-Path $repositoryDirectory $repositoryFile.Destination
    Copy-Item -LiteralPath $source -Destination $destination
    $checksumLines.Add("$($repositoryFile.Spec.sha256)  $($repository.id)/$($repositoryFile.Destination)")
  }
}
foreach ($artifact in $dependencyManifest.artifacts) {
  if ($artifact.filename -notmatch '^[A-Za-z0-9._+~-]+\.apk$') { throw "Unsafe dependency filename: $($artifact.filename)" }
  $source = Join-Path (Join-Path $dependencyCacheRoot 'packages') $artifact.filename
  $destination = Join-Path (Join-Path $stagingRoot $artifact.repository) $artifact.filename
  Copy-Item -LiteralPath $source -Destination $destination
  $checksumLines.Add("$($artifact.sha256)  $($artifact.repository)/$($artifact.filename)")
}
[IO.File]::WriteAllText((Join-Path $stagingRoot 'SHA256SUMS'), ($checksumLines -join "`n") + "`n", $utf8WithoutBom)
$guestRepositoryArguments = @($repositoryLines | ForEach-Object { "--repository '$_'" }) -join ' '

$sshArguments = @(
  '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=2', '-p', [string]$ManagementHostPort, 'root@127.0.0.1'
)
$scpArguments = @(
  '-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=5', '-P', [string]$ManagementHostPort
)
$script:process = $null
$script:bootNumber = 0
$serialLogs = [Collections.Generic.List[string]]::new()
$qemuErrorLogs = [Collections.Generic.List[string]]::new()

function Wait-ForSsh {
  param([string]$Phase)
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($script:process.HasExited) { throw "QEMU exited before SSH became available during $Phase." }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) { return }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "SSH did not become available within $TimeoutSeconds seconds during $Phase."
}

function Start-PersistentGuest {
  param([string]$Phase)
  $script:bootNumber++
  $serialLogPath = Join-Path $evidenceDirectory "$prefix-boot-$('{0:d2}' -f $script:bootNumber)-serial.log"
  $qemuErrorPath = Join-Path $evidenceDirectory "$prefix-boot-$('{0:d2}' -f $script:bootNumber)-qemu-error.log"
  $serialLogs.Add($serialLogPath)
  $qemuErrorLogs.Add($qemuErrorPath)
  $arguments = [Collections.Generic.List[string]]::new()
  foreach ($argument in @(
    '-name', 'Elysium-Multi-Uplink-Transaction-Recovery', '-machine', $baseline.machine,
    '-m', [string]$baseline.memoryMiB, '-smp', [string]$baseline.cpus,
    '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
    '-drive', "file=$overlayPath,format=qcow2,if=$($baseline.disk.interface)",
    '-display', 'none', '-monitor', 'none', '-serial', "file:$serialLogPath"
  )) { $arguments.Add($argument) }
  foreach ($argument in @($topology.QemuArguments)) { $arguments.Add([string]$argument) }
  $startArguments = $arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
  $script:process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh -Phase $Phase
}

function Stop-GuestAbruptly {
  if (-not $script:process -or $script:process.HasExited) { throw 'QEMU is not running at the requested power-loss point.' }
  Stop-Process -Id $script:process.Id -Force
  if (-not $script:process.WaitForExit(10000)) { throw 'QEMU did not exit after the simulated power loss.' }
  $script:process = $null
}

function Restart-Guest {
  param([string]$Phase, [string]$PreviousBootId)
  & ssh @sshArguments 'reboot' 2>$null
  $disconnectDeadline = (Get-Date).AddSeconds(20)
  do {
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -ne 0) { break }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $disconnectDeadline)
  if ($LASTEXITCODE -eq 0) { throw "Guest did not disconnect during $Phase." }
  Wait-ForSsh -Phase $Phase
  $bootId = Get-BootId
  if ($bootId -eq $PreviousBootId) { throw "Kernel boot ID did not change during $Phase." }
  return $bootId
}

function Invoke-Guest {
  param([Parameter(Mandatory)][string]$Command)
  $output = ((& ssh @sshArguments $Command 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) { throw "Guest command failed: $Command`n$output" }
  return $output
}

function Invoke-TransactionProbe {
  param([Parameter(Mandatory)][string]$Arguments)
  return (Invoke-Guest -Command "'$guestTransactionProbePath' $Arguments") | ConvertFrom-Json -ErrorAction Stop
}

function Get-BootId {
  return Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id'
}

function Get-ConfigHashes {
  return [ordered]@{
    network = Invoke-Guest -Command "sha256sum /etc/config/network | cut -d' ' -f1"
    firewall = Invoke-Guest -Command "sha256sum /etc/config/firewall | cut -d' ' -f1"
    mwan3 = Invoke-Guest -Command "sha256sum /etc/config/mwan3 | cut -d' ' -f1"
  }
}

function Test-ConfigHashes {
  param([System.Collections.IDictionary]$Actual, [System.Collections.IDictionary]$Expected)
  return $Actual.network -eq $Expected.network -and $Actual.firewall -eq $Expected.firewall -and $Actual.mwan3 -eq $Expected.mwan3
}

function Get-CurrentBundleHash {
  return (Invoke-TransactionProbe -Arguments "status '$stateRoot' /etc/config").currentBundleSha256
}

function Prepare-And-ApplyCandidate {
  param([string]$TransactionId, [int]$Now)
  $applied = Invoke-TransactionProbe -Arguments "executor-apply '$stateRoot' /etc/config '$candidateDirectory' '$TransactionId' 60 $Now"
  if ($applied.state -ne 'AwaitingConfirmation' -or
      $applied.previousBundleSha256 -ne $script:originalBundleHash -or
      $applied.candidateBundleSha256 -ne $script:candidateBundleHash -or
      $applied.currentBundleSha256 -ne $script:candidateBundleHash) {
    throw "Transaction $TransactionId did not apply the expected complete bundles through the production executor."
  }
  if (-not (Test-ConfigHashes -Actual (Get-ConfigHashes) -Expected $script:candidateHashes)) {
    throw "Transaction $TransactionId did not apply all three candidate files."
  }
}

function Read-BootRecoveryResult {
  param([string]$Scenario)
  $json = Invoke-Guest -Command "cat '$stateRoot/boot-recovery-result.json'"
  $path = Join-Path $evidenceDirectory "$prefix-$Scenario.json"
  [IO.File]::WriteAllText($path, $json, $utf8WithoutBom)
  return [ordered]@{ path = $path; result = ($json | ConvertFrom-Json -ErrorAction Stop) }
}

function Assert-RecoveredOriginal {
  param([string]$Scenario)
  $bootEvidence = Read-BootRecoveryResult -Scenario $Scenario
  $hashes = Get-ConfigHashes
  $bundleHash = Get-CurrentBundleHash
  if ($bootEvidence.result.state -ne 'RolledBack' -or $bundleHash -ne $script:originalBundleHash -or
      -not (Test-ConfigHashes -Actual $hashes -Expected $script:originalHashes)) {
    throw "$Scenario did not restore all three files to the last confirmed bundle."
  }
  return [ordered]@{ bootId = Get-BootId; state = $bootEvidence.result.state; bundleSha256 = $bundleHash; hashes = $hashes; evidence = $bootEvidence.path; status = 'PASS' }
}

$runError = $null
$scenarioEvidence = [ordered]@{}
$script:originalHashes = $null
$script:candidateHashes = $null
$script:originalBundleHash = $null
$script:candidateBundleHash = $null
$recoveryStart = $null
$networkStart = $null
$facts = [ordered]@{ release = $null; kernel = $null; mwan3Version = $null; healthTargets = $healthTargets }
$cleanRestartCount = 0
$abruptTerminationCount = 0
try {
  Start-PersistentGuest -Phase 'initial recovery-matrix boot'
  $initialBootId = Get-BootId

  Invoke-Guest -Command "mkdir -p '/etc/elysium-test'" | Out-Null
  $transferOutput = ((& scp @scpArguments -r $stagingRoot "root@127.0.0.1:$guestRepositoryRoot" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -eq 0) { $transferOutput += "`n" + ((& scp @scpArguments $candidateProbeFile "root@127.0.0.1:$guestCandidateProbePath" 2>&1) -join "`n") }
  if ($LASTEXITCODE -eq 0) { $transferOutput += "`n" + ((& scp @scpArguments $transactionProbeFile "root@127.0.0.1:$guestTransactionProbePath" 2>&1) -join "`n") }
  if ($LASTEXITCODE -eq 0) { $transferOutput += "`n" + ((& scp @scpArguments $initPath 'root@127.0.0.1:/etc/init.d/elysium-multi-uplink-recovery' 2>&1) -join "`n") }
  [IO.File]::WriteAllText($transferLogPath, $transferOutput.Trim(), $utf8WithoutBom)
  if ($LASTEXITCODE -ne 0) { throw 'Could not install the recovery matrix inputs.' }

  Invoke-Guest -Command "chmod 700 '$guestCandidateProbePath' '$guestTransactionProbePath'; chmod 755 /etc/init.d/elysium-multi-uplink-recovery; /etc/init.d/elysium-multi-uplink-recovery enable" | Out-Null
  if ((Invoke-Guest -Command "sha256sum '$guestCandidateProbePath' | cut -d' ' -f1") -ne $candidateProbeHash -or
      (Invoke-Guest -Command "sha256sum '$guestTransactionProbePath' | cut -d' ' -f1") -ne $transactionProbeHash) {
    throw 'A guest test probe did not match its host SHA-256.'
  }
  $verified = Invoke-Guest -Command "cd '$guestRepositoryRoot' && sha256sum -c SHA256SUMS"
  if (@($verified -split "`r?`n" | Where-Object { $_ -match ': OK$' }).Count -ne $checksumLines.Count) {
    throw 'The guest did not verify every frozen dependency file.'
  }
  $installOutput = (& ssh @sshArguments "apk add --no-network --repositories-file /dev/null $guestRepositoryArguments 'mwan3=2.12.0-r3'" 2>&1) -join "`n"
  [IO.File]::WriteAllText($installLogPath, $installOutput, $utf8WithoutBom)
  if ($LASTEXITCODE -ne 0 -or $installOutput -match 'UNTRUSTED signature|(?m)^ERROR:') {
    throw 'Trusted offline mwan3 installation failed.'
  }

  $facts.release = Invoke-Guest -Command '. /etc/openwrt_release; printf "%s" "$DISTRIB_RELEASE"'
  $facts.kernel = Invoke-Guest -Command 'uname -r'
  $facts.mwan3Version = Invoke-Guest -Command "apk list --installed mwan3 | sed -n 's/^mwan3-\([^ ]*\).*/\1/p'"
  if ($facts.release -ne '25.12.5' -or $facts.kernel -ne '6.12.94' -or $facts.mwan3Version -ne '2.12.0-r3') {
    throw 'The recovery matrix guest does not match the frozen OpenWrt and mwan3 baseline.'
  }

  $healthCommands = @($healthTargets | ForEach-Object { "uci add_list mwan3.wan.track_ip='$_'" }) -join '; '
  Invoke-Guest -Command "uci -q delete mwan3.wan.track_ip; $healthCommands; uci set mwan3.wan.reliability='1'; uci commit mwan3; sync" | Out-Null
  $recoveryStart = Invoke-Guest -Command "sed -n 's/^START=//p' /etc/init.d/elysium-multi-uplink-recovery"
  $networkStart = Invoke-Guest -Command "sed -n 's/^START=//p' /etc/init.d/network"
  if ([int]$recoveryStart -ge [int]$networkStart) { throw 'Multi-uplink recovery must start before the network service.' }

  $candidateJson = Invoke-Guest -Command "'$guestCandidateProbePath' balanced eth1 eth2 '$($healthTargets[0])' '$($healthTargets[1])' 1"
  [IO.File]::WriteAllText($candidateLogPath, $candidateJson, $utf8WithoutBom)
  $candidate = $candidateJson | ConvertFrom-Json -ErrorAction Stop
  if ($candidate.mode -ne 'balanced') { throw 'The candidate probe did not create the balanced fixture.' }
  Invoke-Guest -Command "rm -rf '$candidateDirectory' '$stateRoot'; mkdir -m 700 '$candidateDirectory'; cp /tmp/elysium-multi-uplink-candidate-balanced/network /tmp/elysium-multi-uplink-candidate-balanced/firewall /tmp/elysium-multi-uplink-candidate-balanced/mwan3 '$candidateDirectory/'; chmod 600 '$candidateDirectory/network' '$candidateDirectory/firewall' '$candidateDirectory/mwan3'; sync" | Out-Null
  $script:originalHashes = Get-ConfigHashes
  $script:candidateHashes = [ordered]@{
    network = Invoke-Guest -Command "sha256sum '$candidateDirectory/network' | cut -d' ' -f1"
    firewall = Invoke-Guest -Command "sha256sum '$candidateDirectory/firewall' | cut -d' ' -f1"
    mwan3 = Invoke-Guest -Command "sha256sum '$candidateDirectory/mwan3' | cut -d' ' -f1"
  }

  $probeBaseline = Invoke-TransactionProbe -Arguments "prepare '$stateRoot' /etc/config '$candidateDirectory' bootstrap-bundle-hashes 60"
  $script:originalBundleHash = $probeBaseline.previousBundleSha256
  $script:candidateBundleHash = $probeBaseline.candidateBundleSha256
  $bootstrapRecovery = Invoke-TransactionProbe -Arguments "recover '$stateRoot' /etc/config"
  if ($bootstrapRecovery.state -ne 'RolledBack') { throw 'Could not close the bundle-hash bootstrap transaction.' }

  Prepare-And-ApplyCandidate -TransactionId 'executor-undo-0' -Now 50
  $executorUndo = Invoke-TransactionProbe -Arguments "executor-undo '$stateRoot' /etc/config"
  $executorUndoHashes = Get-ConfigHashes
  if ($executorUndo.state -ne 'RolledBack' -or
      $executorUndo.currentBundleSha256 -ne $script:originalBundleHash -or
      -not (Test-ConfigHashes -Actual $executorUndoHashes -Expected $script:originalHashes)) {
    throw 'The production multi-uplink executor did not restore the complete bundle on explicit undo.'
  }
  $scenarioEvidence.productionExecutorUndo = [ordered]@{
    state = $executorUndo.state
    bundleSha256 = $executorUndo.currentBundleSha256
    hashes = $executorUndoHashes
    status = 'PASS'
  }

  Prepare-And-ApplyCandidate -TransactionId 'restart-awaiting-1' -Now 100
  $restartBootId = Restart-Guest -Phase 'unconfirmed multi-uplink restart' -PreviousBootId $initialBootId
  $cleanRestartCount++
  $scenarioEvidence.unconfirmedRestart = Assert-RecoveredOriginal -Scenario 'restart-unconfirmed'
  $stableBootId = Restart-Guest -Phase 'completed rollback restart' -PreviousBootId $restartBootId
  $cleanRestartCount++
  $scenarioEvidence.completedRollbackRestart = Assert-RecoveredOriginal -Scenario 'restart-rolled-back'

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-awaiting-2' -Now 200
  Invoke-Guest -Command 'sync' | Out-Null
  Stop-GuestAbruptly
  $abruptTerminationCount++
  Start-PersistentGuest -Phase 'awaiting-confirmation power-loss recovery'
  $scenarioEvidence.awaitingConfirmation = Assert-RecoveredOriginal -Scenario 'powerloss-awaiting'

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-required-3' -Now 300
  $required = Invoke-TransactionProbe -Arguments "require-rollback '$stateRoot'"
  if ($required.state -ne 'RollbackRequired') { throw 'The rollback-required fault point was not persisted.' }
  Invoke-Guest -Command 'sync' | Out-Null
  Stop-GuestAbruptly
  $abruptTerminationCount++
  Start-PersistentGuest -Phase 'rollback-required power-loss recovery'
  $scenarioEvidence.rollbackRequired = Assert-RecoveredOriginal -Scenario 'powerloss-required'

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-partial-4' -Now 400
  $required = Invoke-TransactionProbe -Arguments "require-rollback '$stateRoot'"
  $partial = Invoke-TransactionProbe -Arguments "restore-file-only '$stateRoot' /etc/config network"
  $partialHashes = Get-ConfigHashes
  if ($required.state -ne 'RollbackRequired' -or $partial.state -ne 'RollbackRequired' -or
      $partialHashes.network -ne $script:originalHashes.network -or
      $partialHashes.firewall -ne $script:candidateHashes.firewall -or
      $partialHashes.mwan3 -ne $script:candidateHashes.mwan3) {
    throw 'The one-of-three-restored power-loss point was not established.'
  }
  Invoke-Guest -Command 'sync' | Out-Null
  Stop-GuestAbruptly
  $abruptTerminationCount++
  Start-PersistentGuest -Phase 'partial-bundle power-loss recovery'
  $partialRecovered = Assert-RecoveredOriginal -Scenario 'powerloss-partial'
  $partialRecovered['beforePowerLossHashes'] = $partialHashes
  $scenarioEvidence.partialBundleRestored = $partialRecovered

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-restored-5' -Now 500
  $required = Invoke-TransactionProbe -Arguments "require-rollback '$stateRoot'"
  $restoredOnly = Invoke-TransactionProbe -Arguments "restore-bundle-only '$stateRoot' /etc/config"
  if ($required.state -ne 'RollbackRequired' -or $restoredOnly.state -ne 'RollbackRequired' -or
      $restoredOnly.currentBundleSha256 -ne $script:originalBundleHash) {
    throw 'The restored-bundle-before-terminal fault point was not established.'
  }
  Invoke-Guest -Command 'sync' | Out-Null
  Stop-GuestAbruptly
  $abruptTerminationCount++
  Start-PersistentGuest -Phase 'restored-bundle power-loss recovery'
  $scenarioEvidence.restoredBeforeTerminal = Assert-RecoveredOriginal -Scenario 'powerloss-restored-before-terminal'

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-committed-6' -Now 600
  $committed = Invoke-TransactionProbe -Arguments "executor-confirm '$stateRoot' /etc/config 620"
  if ($committed.state -ne 'Committed') { throw 'The committed fault point was not persisted.' }
  Invoke-Guest -Command 'sync' | Out-Null
  Stop-GuestAbruptly
  $abruptTerminationCount++
  Start-PersistentGuest -Phase 'committed power-loss restart'
  $committedEvidence = Read-BootRecoveryResult -Scenario 'powerloss-committed'
  $committedHashes = Get-ConfigHashes
  $committedBundleHash = Get-CurrentBundleHash
  if ($committedEvidence.result.state -ne 'Committed' -or $committedBundleHash -ne $script:candidateBundleHash -or
      -not (Test-ConfigHashes -Actual $committedHashes -Expected $script:candidateHashes)) {
    throw 'Power loss after commit did not preserve the complete confirmed candidate bundle.'
  }
  $scenarioEvidence.committed = [ordered]@{ bootId = Get-BootId; state = $committedEvidence.result.state; bundleSha256 = $committedBundleHash; hashes = $committedHashes; evidence = $committedEvidence.path; status = 'PASS' }

  $bootIds = @(
    $initialBootId, $restartBootId, $stableBootId,
    $scenarioEvidence.awaitingConfirmation.bootId,
    $scenarioEvidence.rollbackRequired.bootId,
    $scenarioEvidence.partialBundleRestored.bootId,
    $scenarioEvidence.restoredBeforeTerminal.bootId,
    $scenarioEvidence.committed.bootId
  )
  if (@($bootIds | Select-Object -Unique).Count -ne 8) {
    throw 'The recovery matrix did not produce eight distinct kernel boot IDs.'
  }
} catch {
  $runError = $_.Exception.Message
} finally {
  if ($script:process -and -not $script:process.HasExited) {
    Stop-Process -Id $script:process.Id -Force -ErrorAction SilentlyContinue
    $null = $script:process.WaitForExit(10000)
    $script:process = $null
  }
}

$overlayCheckOutput = (& $runtime.QemuImg check $overlayPath 2>&1) -join "`n"
$overlayCheckExitCode = $LASTEXITCODE
[IO.File]::WriteAllText($overlayCheckPath, $overlayCheckOutput, $utf8WithoutBom)
if ($overlayCheckExitCode -ne 0 -and -not $runError) {
  $runError = "The reusable QCOW2 overlay failed qemu-img check with exit code $overlayCheckExitCode."
}
$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$baseImageUnmodified = $baseImageHashAfter -eq $baseImageHashBefore
if (-not $baseImageUnmodified -and -not $runError) {
  $runError = 'The official OpenWrt base image changed during multi-uplink recovery validation.'
}
$result = [ordered]@{
  validation = 'NET-MULTI-WAN-TXN-RECOVERY-MATRIX-QEMU-001'
  validations = [ordered]@{
    executor = 'NET-MULTI-WAN-TXN-EXECUTOR-QEMU-001'
    restart = 'NET-MULTI-WAN-TXN-RESTART-QEMU-001'
    powerLoss = 'NET-MULTI-WAN-TXN-POWERLOSS-QEMU-001'
  }
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  sourceRevision = $sourceRevision
  facts = $facts
  startOrder = [ordered]@{ recovery = $recoveryStart; network = $networkStart; recoveryRunsFirst = $recoveryStart -and $networkStart -and [int]$recoveryStart -lt [int]$networkStart }
  bundles = [ordered]@{ previous = $script:originalBundleHash; candidate = $script:candidateBundleHash }
  fileHashes = [ordered]@{ previous = $script:originalHashes; candidate = $script:candidateHashes }
  scenarios = $scenarioEvidence
  cleanRestartCount = $cleanRestartCount
  abruptTerminationCount = $abruptTerminationCount
  candidateProbe = [ordered]@{ bytes = $candidateProbeBytes; sha256 = $candidateProbeHash; testOnly = $true }
  transactionProbe = [ordered]@{ bytes = $transactionProbeBytes; sha256 = $transactionProbeHash; testOnly = $true }
  reusableOverlay = [ordered]@{ path = $overlayPath; format = $overlayInfo.format; backingFile = $overlayInfo.'backing-filename'; checkExitCode = $overlayCheckExitCode; checkEvidence = $overlayCheckPath }
  isolation = [ordered]@{ networksRestricted = $true; managementBindAddress = '127.0.0.1'; baseImageHashBefore = $baseImageHashBefore; baseImageHashAfter = $baseImageHashAfter; baseImageUnmodified = $baseImageUnmodified; realDeviceChanged = $false }
  evidence = [ordered]@{ candidate = $candidateLogPath; transferLog = $transferLogPath; installLog = $installLogPath; serialLogs = $serialLogs; qemuErrorLogs = $qemuErrorLogs }
  error = $runError
}
[IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 12), $utf8WithoutBom)
if ($runError) { throw "$runError Evidence: $resultPath" }

[pscustomobject]@{
  Validation = $result.validation
  RestartRecovery = 'PASS'
  ProductionExecutor = 'PASS'
  PowerLossScenarios = 'PASS'
  CleanRestarts = $result.cleanRestartCount
  AbruptTerminations = $result.abruptTerminationCount
  PartialThreeFileRecovery = 'PASS'
  CommittedPersistence = 'PASS'
  OverlayConsistency = 'PASS'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
