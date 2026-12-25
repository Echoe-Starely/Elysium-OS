[CmdletBinding()]
param(
  [string]$ProbePath,
  [string]$TrafficProbePath,
  [string]$TransactionProbePath,
  [string]$DependencyManifestPath,
  [string]$DependencyCacheDirectory,
  [string]$ImagePath,
  [string]$RuntimePath,
  [ValidateRange(30, 300)]
  [int]$TimeoutSeconds = 120,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort,
  [switch]$ApplyAndRestore,
  [switch]$ValidateFailover,
  [switch]$ValidateTraffic,
  [switch]$ValidateConnectionRecovery,
  [switch]$ValidateThreeWan,
  [switch]$ValidateTransactionUndo
)

$ErrorActionPreference = 'Stop'
$selectedGates = @($ValidateFailover, $ValidateTraffic, $ValidateConnectionRecovery, $ValidateThreeWan, $ValidateTransactionUndo) | Where-Object { $_ }
if (@($selectedGates).Count -gt 1) {
  throw 'Failover, traffic, connection-recovery, three-WAN, and transaction-undo validation must run as separate isolated gates.'
}
$usesTrafficTopology = $ValidateTraffic -or $ValidateConnectionRecovery
$usesTransactionProbe = $ValidateTransactionUndo
$usesQmp = $ValidateFailover -or $ValidateConnectionRecovery -or $ValidateThreeWan
if ($ValidateFailover -or $ValidateTraffic -or $ValidateConnectionRecovery -or $ValidateThreeWan -or $ValidateTransactionUndo) { $ApplyAndRestore = $true }
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$topologyPath = Join-Path $PSScriptRoot 'product-network-topology.json'
$prepareDependenciesPath = Join-Path $projectRoot 'platform\openwrt\tools\Prepare-MultiUplinkDependencies.ps1'
$buildProbePath = Join-Path $projectRoot 'platform\openwrt\tools\Build-OpenWrtMultiUplinkCandidateProbe.ps1'
$buildTrafficProbePath = Join-Path $projectRoot 'platform\openwrt\tools\Build-OpenWrtMultiUplinkTrafficProbe.ps1'
$buildTransactionProbePath = Join-Path $projectRoot 'platform\openwrt\tools\Build-OpenWrtMultiUplinkTransactionProbe.ps1'
if (-not $ProbePath) {
  $ProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-multi-uplink-candidate-probe'
}
if (-not $DependencyManifestPath) {
  $DependencyManifestPath = Join-Path $projectRoot 'platform\openwrt\profiles\multi-uplink-artifacts.json'
}
if (-not $TrafficProbePath) {
  $TrafficProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-multi-uplink-traffic-probe'
}
if (-not $TransactionProbePath) {
  $TransactionProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-multi-uplink-transaction-probe'
}
if (-not $DependencyCacheDirectory) {
  $DependencyCacheDirectory = Join-Path $projectRoot '.tmp\openwrt-dependencies\multi-uplink'
}

$sourceRevision = (& git -C $projectRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) { throw 'Could not resolve the committed source revision.' }
& git -C $projectRoot diff --quiet HEAD -- crates/elysiumd/src/openwrt_multi_uplink_plan.rs crates/elysiumd/src/openwrt_multi_uplink_candidate.rs crates/elysiumd/src/openwrt_multi_uplink_transaction.rs crates/elysiumd/src/network_role_recovery.rs crates/elysiumd/src/network_role_transaction.rs crates/elysiumd/src/network_role_transaction_store.rs crates/elysiumd/examples/openwrt-multi-uplink-candidate-probe.rs crates/elysiumd/examples/openwrt-multi-uplink-traffic-probe.rs crates/elysiumd/examples/openwrt-multi-uplink-transaction-probe.rs platform/openwrt/tools/Build-OpenWrtMultiUplinkCandidateProbe.ps1 platform/openwrt/tools/Build-OpenWrtMultiUplinkTrafficProbe.ps1 platform/openwrt/tools/Build-OpenWrtMultiUplinkTransactionProbe.ps1 Infrastructure/Qemu/Test-QemuMultiUplinkCandidates.ps1
if ($LASTEXITCODE -ne 0) { throw 'The candidate probe inputs differ from the committed source.' }

$buildResult = & $buildProbePath
$probeFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProbePath)
$probeChecksumPath = "$probeFile.sha256"
if (-not (Test-Path -LiteralPath $probeFile -PathType Leaf) -or -not (Test-Path -LiteralPath $probeChecksumPath -PathType Leaf)) {
  throw 'The test-only multi-uplink candidate probe or checksum is missing.'
}
$probeHash = (Get-FileHash -LiteralPath $probeFile -Algorithm SHA256).Hash.ToLowerInvariant()
$probeBytes = (Get-Item -LiteralPath $probeFile).Length
if ($buildResult.SHA256 -ne $probeHash -or
    (Get-Content -LiteralPath $probeChecksumPath -Raw -Encoding ASCII).Trim() -ne "$probeHash  openwrt-multi-uplink-candidate-probe") {
  throw 'The candidate probe does not match its freshly built checksum.'
}

$trafficProbeFile = $null
$trafficProbeHash = $null
$trafficProbeBytes = $null
if ($usesTrafficTopology) {
  $trafficBuildResult = & $buildTrafficProbePath
  $trafficProbeFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TrafficProbePath)
  $trafficProbeChecksumPath = "$trafficProbeFile.sha256"
  if (-not (Test-Path -LiteralPath $trafficProbeFile -PathType Leaf) -or
      -not (Test-Path -LiteralPath $trafficProbeChecksumPath -PathType Leaf)) {
    throw 'The test-only multi-uplink traffic probe or checksum is missing.'
  }
  $trafficProbeHash = (Get-FileHash -LiteralPath $trafficProbeFile -Algorithm SHA256).Hash.ToLowerInvariant()
  $trafficProbeBytes = (Get-Item -LiteralPath $trafficProbeFile).Length
  if ($trafficBuildResult.SHA256 -ne $trafficProbeHash -or
      (Get-Content -LiteralPath $trafficProbeChecksumPath -Raw -Encoding ASCII).Trim() -ne "$trafficProbeHash  openwrt-multi-uplink-traffic-probe") {
    throw 'The traffic probe does not match its freshly built checksum.'
  }
}

$transactionProbeFile = $null
$transactionProbeHash = $null
$transactionProbeBytes = $null
if ($usesTransactionProbe) {
  $transactionBuildResult = & $buildTransactionProbePath
  $transactionProbeFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TransactionProbePath)
  $transactionProbeChecksumPath = "$transactionProbeFile.sha256"
  if (-not (Test-Path -LiteralPath $transactionProbeFile -PathType Leaf) -or
      -not (Test-Path -LiteralPath $transactionProbeChecksumPath -PathType Leaf)) {
    throw 'The test-only multi-uplink transaction probe or checksum is missing.'
  }
  $transactionProbeHash = (Get-FileHash -LiteralPath $transactionProbeFile -Algorithm SHA256).Hash.ToLowerInvariant()
  $transactionProbeBytes = (Get-Item -LiteralPath $transactionProbeFile).Length
  if ($transactionBuildResult.SHA256 -ne $transactionProbeHash -or
      (Get-Content -LiteralPath $transactionProbeChecksumPath -Raw -Encoding ASCII).Trim() -ne "$transactionProbeHash  openwrt-multi-uplink-transaction-probe") {
    throw 'The transaction probe does not match its freshly built checksum.'
  }
}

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
if (-not $runtime -or -not $runtime.Firmware) { throw 'QEMU and x86-64 UEFI firmware are required.' }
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
$qmpHostPort = $null
if ($usesQmp) {
  do { $qmpHostPort = Get-FreeLoopbackPort } while ($qmpHostPort -eq $ManagementHostPort)
}
$productPortCount = if ($ValidateThreeWan) { 4 } else { 3 }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount $productPortCount -ConfigurationPath $topologyPath -EnableLocalManagement -ManagementHostPort $ManagementHostPort
if (@($topology.Networks | Where-Object HasManagementForwarding).Count -ne 1) {
  throw 'Expected exactly one loopback-only management forwarding.'
}
$deterministicHealth = $ValidateFailover -or $usesTrafficTopology -or $ValidateThreeWan -or $ValidateTransactionUndo
$healthTargets = if ($usesTrafficTopology) {
  @('10.70.1.2', '10.70.2.2')
} elseif ($ValidateThreeWan) {
  @('10.70.1.2', '10.70.2.2', '10.70.3.2')
} elseif ($ValidateFailover -or $ValidateTransactionUndo) {
  @([string]$topology.Networks[1].HostAddress, [string]$topology.Networks[2].HostAddress)
} else { @('1.0.0.1', '1.1.1.1', '208.67.222.222', '208.67.220.220') }
$healthReliability = if ($deterministicHealth) { 1 } else { 2 }
$healthTargetText = $healthTargets -join ' '

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = if ($ValidateFailover) {
  "multi-uplink-failover-qemu-$timestamp"
} elseif ($ValidateTraffic) {
  "multi-uplink-traffic-qemu-$timestamp"
} elseif ($ValidateConnectionRecovery) {
  "multi-uplink-connection-recovery-qemu-$timestamp"
} elseif ($ValidateThreeWan) {
  "multi-uplink-three-wan-qemu-$timestamp"
} elseif ($ValidateTransactionUndo) {
  "multi-uplink-transaction-undo-qemu-$timestamp"
} elseif ($ApplyAndRestore) {
  "multi-uplink-apply-qemu-$timestamp"
} else { "multi-uplink-candidates-qemu-$timestamp" }
$stagingRoot = Join-Path $projectRoot ".tmp\qemu\staging\$prefix"
$serialLogPath = Join-Path $evidenceDirectory "$prefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$prefix-qemu-error.log"
$transferLogPath = Join-Path $evidenceDirectory "$prefix-transfer.txt"
$installLogPath = Join-Path $evidenceDirectory "$prefix-apk-add.txt"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$guestRepositoryRoot = '/tmp/elysium-multi-uplink-repositories'
$guestProbePath = '/tmp/openwrt-multi-uplink-candidate-probe'
$guestTrafficProbePath = '/tmp/openwrt-multi-uplink-traffic-probe'
$guestTransactionProbePath = '/tmp/openwrt-multi-uplink-transaction-probe'
$utf8WithoutBom = [Text.UTF8Encoding]::new($false)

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

$arguments = [Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-Multi-Uplink-Candidates', '-machine', $baseline.machine,
  '-m', [string]$baseline.memoryMiB, '-smp', [string]$baseline.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
  '-drive', "file=$resolvedImagePath,format=$($baseline.disk.format),if=$($baseline.disk.interface),snapshot=on",
  '-display', 'none', '-monitor', 'none', '-serial', "file:$serialLogPath", '-no-reboot'
)) { $arguments.Add($argument) }
if ($usesQmp) {
  $arguments.Add('-qmp')
  $arguments.Add("tcp:127.0.0.1:$qmpHostPort,server=on,wait=off")
}
$topologyArguments = @($topology.QemuArguments)
if ($usesTrafficTopology) {
  $trafficSocketPorts = [Collections.Generic.List[int]]::new()
  while ($trafficSocketPorts.Count -lt 3) {
    $candidatePort = Get-FreeLoopbackPort
    if ($candidatePort -ne $ManagementHostPort -and -not $trafficSocketPorts.Contains($candidatePort)) {
      $trafficSocketPorts.Add($candidatePort)
    }
  }
  $trafficTarget = '198.18.0.10'
  $trafficTargetPort = 18080
  for ($index = 0; $index -lt $topologyArguments.Count; $index++) {
    if ($topologyArguments[$index] -match '^user,id=product1,') {
      $topologyArguments[$index] = "socket,id=product1,listen=127.0.0.1:$($trafficSocketPorts[1])"
    } elseif ($topologyArguments[$index] -match '^user,id=product2,') {
      $topologyArguments[$index] = "socket,id=product2,listen=127.0.0.1:$($trafficSocketPorts[2])"
    }
  }
  $topologyArguments += @(
    '-netdev', "socket,id=product3,listen=127.0.0.1:$($trafficSocketPorts[0])",
    '-device', 'virtio-net-pci,netdev=product3,mac=52:54:00:70:00:04',
    '-netdev', "socket,id=product4,connect=127.0.0.1:$($trafficSocketPorts[0])",
    '-device', 'virtio-net-pci,netdev=product4,mac=52:54:00:70:00:05',
    '-netdev', "socket,id=product5,connect=127.0.0.1:$($trafficSocketPorts[1])",
    '-device', 'virtio-net-pci,netdev=product5,mac=52:54:00:70:00:06',
    '-netdev', "socket,id=product6,connect=127.0.0.1:$($trafficSocketPorts[2])",
    '-device', 'virtio-net-pci,netdev=product6,mac=52:54:00:70:00:07'
  )
}
foreach ($argument in $topologyArguments) { $arguments.Add([string]$argument) }

$sshArguments = @(
  '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=2', '-p', [string]$ManagementHostPort, 'root@127.0.0.1'
)
$scpArguments = @(
  '-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR', '-o', 'ConnectTimeout=5', '-P', [string]$ManagementHostPort
)

function Wait-ForSsh {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($process.HasExited) { throw 'QEMU exited before SSH became available.' }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) { return }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "SSH did not become available within $TimeoutSeconds seconds."
}

function Invoke-Guest {
  param([Parameter(Mandatory)][string]$Command)
  $output = ((& ssh @sshArguments $Command 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) { throw "Guest command failed: $Command`n$output" }
  return $output
}

function Invoke-QmpSetLink {
  param(
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][bool]$Up
  )
  if (-not $usesQmp -or -not $qmpHostPort) { throw 'QMP link control is not enabled.' }
  $client = [Net.Sockets.TcpClient]::new()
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

function Wait-Mwan3FailoverState {
  param(
    [Parameter(Mandatory)][ValidateSet('online', 'offline')][string]$WanState,
    [Parameter(Mandatory)][ValidateSet('online', 'offline')][string]$AdditionalState,
    [Parameter(Mandatory)][ValidateSet('wan', 'ely_wan_002')][string]$SelectedInterface,
    [Parameter(Mandatory)][string]$Phase
  )
  $timer = [Diagnostics.Stopwatch]::StartNew()
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $interfaces = Invoke-Guest -Command 'mwan3 interfaces'
    $policies = Invoke-Guest -Command 'mwan3 policies'
    $wanMatches = $interfaces -match "(?m)^ interface wan is $WanState\b"
    $additionalMatches = $interfaces -match "(?m)^ interface ely_wan_002 is $AdditionalState\b"
    $policyMatches = $policies -match "(?ms)^ely_failover:\r?\n $([regex]::Escape($SelectedInterface)) \(100%\)\r?$"
    if ($wanMatches -and $additionalMatches -and $policyMatches) {
      $timer.Stop()
      return [ordered]@{
        phase = $Phase
        elapsedMilliseconds = $timer.ElapsedMilliseconds
        wan = $WanState
        additional = $AdditionalState
        selected = $SelectedInterface
        interfaces = $interfaces
        policies = $policies
      }
    }
    Start-Sleep -Seconds 1
  } while ((Get-Date) -lt $deadline)
  throw "mwan3 did not reach '$Phase' state within $TimeoutSeconds seconds. Last interfaces:`n$interfaces`nLast policies:`n$policies"
}

function Test-ActiveFailoverTransitions {
  $states = [Collections.Generic.List[object]]::new()
  $transitionLogPath = Join-Path $evidenceDirectory "$prefix-failover-transitions.json"
  function Add-ObservedState {
    param([Parameter(Mandatory)][System.Collections.IDictionary]$State)
    $states.Add($State)
    [IO.File]::WriteAllText($transitionLogPath, (@($states) | ConvertTo-Json -Depth 8), $utf8WithoutBom)
  }
  Add-ObservedState (Wait-Mwan3FailoverState -WanState online -AdditionalState online -SelectedInterface wan -Phase 'both-online-primary-selected')

  $null = Invoke-QmpSetLink -Name 'product1' -Up $false
  Wait-ForSsh
  Add-ObservedState (Wait-Mwan3FailoverState -WanState offline -AdditionalState online -SelectedInterface ely_wan_002 -Phase 'primary-link-down-backup-selected')

  $null = Invoke-QmpSetLink -Name 'product1' -Up $true
  Wait-ForSsh
  Add-ObservedState (Wait-Mwan3FailoverState -WanState online -AdditionalState online -SelectedInterface wan -Phase 'primary-link-restored-primary-selected')

  $null = Invoke-QmpSetLink -Name 'product2' -Up $false
  Wait-ForSsh
  Add-ObservedState (Wait-Mwan3FailoverState -WanState online -AdditionalState offline -SelectedInterface wan -Phase 'backup-link-down-primary-retained')

  $null = Invoke-QmpSetLink -Name 'product2' -Up $true
  Wait-ForSsh
  Add-ObservedState (Wait-Mwan3FailoverState -WanState online -AdditionalState online -SelectedInterface wan -Phase 'backup-link-restored-primary-retained')

  return [ordered]@{
    qmpControlAddress = '127.0.0.1'
    qmpControlPort = $qmpHostPort
    managementStayedReachable = $true
    transitionLog = $transitionLogPath
    transitions = @($states)
  }
}

function Test-ActiveBalancedTraffic {
  param(
    [Parameter(Mandatory)][string]$WanAddress,
    [Parameter(Mandatory)][string]$AdditionalWanAddress
  )
  $connectionCount = 400
  $clientAddress = '192.168.1.254'
  $clientReadyPath = '/tmp/elysium-traffic-client.ready'
  $clientReleasePath = '/tmp/elysium-traffic-client.release'
  $clientPidPath = '/tmp/elysium-traffic-client.pid'
  $clientResultPath = '/tmp/elysium-traffic-client-result.json'
  $clientErrorPath = '/tmp/elysium-traffic-client-error.txt'
  $wan1ReadyPath = '/tmp/elysium-traffic-wan1.ready'
  $wan1ReleasePath = '/tmp/elysium-traffic-wan1.release'
  $wan1PidPath = '/tmp/elysium-traffic-wan1.pid'
  $wan1ResultPath = '/tmp/elysium-traffic-wan1-result.json'
  $wan1ErrorPath = '/tmp/elysium-traffic-wan1-error.txt'
  $wan2ReadyPath = '/tmp/elysium-traffic-wan2.ready'
  $wan2ReleasePath = '/tmp/elysium-traffic-wan2.release'
  $wan2PidPath = '/tmp/elysium-traffic-wan2.pid'
  $wan2ResultPath = '/tmp/elysium-traffic-wan2-result.json'
  $wan2ErrorPath = '/tmp/elysium-traffic-wan2-error.txt'
  $conntrackLogPath = Join-Path $evidenceDirectory "$prefix-conntrack.txt"
  $firewallLogPath = Join-Path $evidenceDirectory "$prefix-firewall-counters.txt"
  $trafficLogPath = Join-Path $evidenceDirectory "$prefix-traffic-results.json"
  $trafficDiagnosticLogPath = Join-Path $evidenceDirectory "$prefix-traffic-diagnostic.txt"

  Invoke-Guest -Command "ip link set eth3 master br-lan; ip link set eth3 up; rm -f /tmp/elysium-traffic-*.ready /tmp/elysium-traffic-*.release /tmp/elysium-traffic-*.pid /tmp/elysium-traffic-*-result.json /tmp/elysium-traffic-*-error.txt; '$guestTrafficProbePath' endpoint wan1 eth5 '10.70.1.2/24' '$trafficTarget/32' '$trafficTarget`:$trafficTargetPort' '$wan1ReadyPath' '$wan1ReleasePath' '$wan1PidPath' >'$wan1ResultPath' 2>'$wan1ErrorPath' </dev/null & '$guestTrafficProbePath' endpoint wan2 eth6 '10.70.2.2/24' '$trafficTarget/32' '$trafficTarget`:$trafficTargetPort' '$wan2ReadyPath' '$wan2ReleasePath' '$wan2PidPath' >'$wan2ResultPath' 2>'$wan2ErrorPath' </dev/null &" | Out-Null

  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $endpointState = Invoke-Guest -Command "if test -s '$wan1ReadyPath' && test -s '$wan2ReadyPath'; then echo READY; elif test -s '$wan1ErrorPath' || test -s '$wan2ErrorPath'; then echo ERROR; cat '$wan1ErrorPath' '$wan2ErrorPath' 2>/dev/null; else echo WAITING; fi"
    if ($endpointState -eq 'READY') { break }
    if ($endpointState -match '^ERROR') { throw "The isolated WAN endpoints failed before readiness:`n$endpointState" }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ($endpointState -ne 'READY') { throw 'The isolated WAN endpoints did not become ready.' }

  $healthDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $interfaces = Invoke-Guest -Command 'mwan3 interfaces'
    $policies = Invoke-Guest -Command 'mwan3 policies'
    $bothOnline = $interfaces -match '(?m)^ interface wan is online\b' -and
      $interfaces -match '(?m)^ interface ely_wan_002 is online\b'
    $elyBalancedPolicy = [regex]::Match($policies, '(?ms)^ely_balanced:\r?\n(?: [^\r\n]+\r?\n)+').Value
    $balanced = $elyBalancedPolicy -match '(?m)^ wan \(75%\)$' -and
      $elyBalancedPolicy -match '(?m)^ ely_wan_002 \(25%\)$'
    if ($bothOnline -and $balanced) { break }
    Start-Sleep -Seconds 1
  } while ((Get-Date) -lt $healthDeadline)
  if (-not $bothOnline -or -not $balanced) {
    throw "The two isolated WAN endpoints did not become healthy under the 3:1 policy. Interfaces:`n$interfaces`nPolicies:`n$policies"
  }

  Invoke-Guest -Command "'$guestTrafficProbePath' client eth4 '$clientAddress/24' 192.168.1.1 '$trafficTarget`:$trafficTargetPort' '$connectionCount' '$clientReadyPath' '$clientReleasePath' '$clientPidPath' >'$clientResultPath' 2>'$clientErrorPath' </dev/null &" | Out-Null
  $readyCount = $null
  do {
    $readyState = Invoke-Guest -Command "if test -s '$clientReadyPath'; then cat '$clientReadyPath'; elif test -s '$clientErrorPath'; then echo ERROR; cat '$clientErrorPath'; else echo WAITING; fi"
    if ($readyState -match '^\d+$') {
      $readyCount = [int]$readyState
      break
    }
    if ($readyState -match '^ERROR') {
      $trafficDiagnostic = Invoke-Guest -Command "echo ===router-routes===; ip route; ip rule; echo ===router-neighbours===; ip neigh; echo ===endpoint-pids===; cat '$wan1PidPath' '$wan2PidPath'; for p in `$(cat '$wan1PidPath' '$wan2PidPath'); do echo ===namespace-`$p-tcp===; cat /proc/`$p/net/tcp; echo ===namespace-`$p-route===; cat /proc/`$p/net/route; done; echo ===firewall-forward-lan===; nft list chain inet fw4 forward_lan 2>&1 || true; echo ===firewall-srcnat-wan===; nft list chain inet fw4 srcnat_wan 2>&1 || true; echo ===router-direct-target===; (printf 'diagnostic\n' | nc '$trafficTarget' '$trafficTargetPort') 2>&1 || true"
      [IO.File]::WriteAllText($trafficDiagnosticLogPath, $trafficDiagnostic, $utf8WithoutBom)
      throw "The isolated traffic client failed before readiness:`n$readyState Diagnostic: $trafficDiagnosticLogPath"
    }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ($readyCount -ne $connectionCount) {
    throw "The isolated traffic client did not hold $connectionCount completed connections before the timeout."
  }

  $conntrack = Invoke-Guest -Command "if test -r /proc/net/nf_conntrack; then cat /proc/net/nf_conntrack; elif test -r /proc/net/ip_conntrack; then cat /proc/net/ip_conntrack; fi"
  $firewallCounters = Invoke-Guest -Command "nft list chain inet fw4 forward_lan 2>&1 || true; echo ===srcnat-wan===; nft list chain inet fw4 srcnat_wan 2>&1 || true"
  [IO.File]::WriteAllText($conntrackLogPath, $conntrack, $utf8WithoutBom)
  [IO.File]::WriteAllText($firewallLogPath, $firewallCounters, $utf8WithoutBom)

  $clientFlows = @($conntrack -split "`r?`n" | Where-Object {
    $_ -match "\bsrc=$([regex]::Escape($clientAddress))\s+dst=$([regex]::Escape($trafficTarget))\b"
  })
  $wanNatObserved = @($clientFlows | Where-Object {
    $_ -match "\bsrc=$([regex]::Escape($trafficTarget))\s+dst=$([regex]::Escape($WanAddress))\b"
  }).Count -gt 0
  $additionalNatObserved = @($clientFlows | Where-Object {
    $_ -match "\bsrc=$([regex]::Escape($trafficTarget))\s+dst=$([regex]::Escape($AdditionalWanAddress))\b"
  }).Count -gt 0
  $minimumConntrackCoverage = [Math]::Ceiling($connectionCount * 0.9)
  if ($clientFlows.Count -lt $minimumConntrackCoverage -or -not $wanNatObserved -or -not $additionalNatObserved) {
    throw "Connection tracking did not prove forwarded and masqueraded flows through both WAN addresses."
  }

  Invoke-Guest -Command "touch '$clientReleasePath'" | Out-Null
  do {
    $resultState = Invoke-Guest -Command "if test -s '$clientResultPath'; then cat '$clientResultPath'; elif test -s '$clientErrorPath'; then echo ERROR; cat '$clientErrorPath'; else echo WAITING; fi"
    if ($resultState -match '^\{') { break }
    if ($resultState -match '^ERROR') { throw "The isolated traffic client failed after release:`n$resultState" }
    Start-Sleep -Milliseconds 100
  } while ((Get-Date) -lt $deadline)
  if ($resultState -notmatch '^\{') { throw 'The isolated traffic client did not publish its result.' }
  $clientResult = $resultState | ConvertFrom-Json -ErrorAction Stop
  Invoke-Guest -Command "touch '$wan1ReleasePath' '$wan2ReleasePath'" | Out-Null
  do {
    $endpointResultsState = Invoke-Guest -Command "if test -s '$wan1ResultPath' && test -s '$wan2ResultPath'; then cat '$wan1ResultPath'; echo; cat '$wan2ResultPath'; elif test -s '$wan1ErrorPath' || test -s '$wan2ErrorPath'; then echo ERROR; cat '$wan1ErrorPath' '$wan2ErrorPath' 2>/dev/null; else echo WAITING; fi"
    if ($endpointResultsState -match '^\{.*\}\r?\n\{.*\}$') { break }
    if ($endpointResultsState -match '^ERROR') { throw "The isolated WAN endpoints failed after release:`n$endpointResultsState" }
    Start-Sleep -Milliseconds 100
  } while ((Get-Date) -lt $deadline)
  $endpointLines = @($endpointResultsState -split "`r?`n" | Where-Object { $_ -match '^\{' })
  if ($endpointLines.Count -ne 2) { throw 'The isolated WAN endpoints did not publish both results.' }
  $wan1Result = $endpointLines[0] | ConvertFrom-Json -ErrorAction Stop
  $wan2Result = $endpointLines[1] | ConvertFrom-Json -ErrorAction Stop
  [IO.File]::WriteAllText($trafficLogPath, (@($clientResult, $wan1Result, $wan2Result) | ConvertTo-Json -Depth 8), $utf8WithoutBom)

  $wan1Count = [int]$wan1Result.acceptedConnections
  $wan2Count = [int]$wan2Result.acceptedConnections
  $primaryShare = $wan1Count / $connectionCount
  if (-not $clientResult.testOnly -or -not $wan1Result.testOnly -or -not $wan2Result.testOnly -or
      $clientResult.requestedConnections -ne $connectionCount -or
      $clientResult.completedConnections -ne $connectionCount -or
      $clientResult.wan1Connections -ne $wan1Count -or
      $clientResult.wan2Connections -ne $wan2Count -or
      $wan1Count + $wan2Count -ne $connectionCount -or
      (@($wan1Result.observedSourceAddresses) -join ' ') -ne $WanAddress -or
      (@($wan2Result.observedSourceAddresses) -join ' ') -ne $AdditionalWanAddress -or
      $wan1Count -eq 0 -or $wan2Count -eq 0 -or
      $primaryShare -lt 0.65 -or $primaryShare -gt 0.85) {
    throw "The observed connection distribution did not match the 3:1 policy tolerance. wan1=$wan1Count wan2=$wan2Count"
  }

  return [ordered]@{
    target = "$trafficTarget`:$trafficTargetPort"
    lanClient = $clientAddress
    requestedConnections = $connectionCount
    completedConnections = $connectionCount
    wan1Connections = $wan1Count
    wan2Connections = $wan2Count
    primaryShare = [Math]::Round($primaryShare, 4)
    acceptedPrimaryShareRange = @(0.65, 0.85)
    forwardedLanFlowsObserved = $clientFlows.Count
    minimumConntrackCoverage = $minimumConntrackCoverage
    wanNatObserved = $wanNatObserved
    additionalWanNatObserved = $additionalNatObserved
    wan1ObservedSources = @($wan1Result.observedSourceAddresses)
    wan2ObservedSources = @($wan2Result.observedSourceAddresses)
    conntrackLog = $conntrackLogPath
    firewallLog = $firewallLogPath
    trafficResultLog = $trafficLogPath
  }
}

function Test-ActiveConnectionRecovery {
  param(
    [Parameter(Mandatory)][string]$WanAddress,
    [Parameter(Mandatory)][string]$AdditionalWanAddress
  )
  $clientAddress = '192.168.1.254'
  $sessionReadyPath = '/tmp/elysium-traffic-session.ready'
  $primaryDownPath = '/tmp/elysium-traffic-session-primary-down'
  $primaryDownReadyPath = '/tmp/elysium-traffic-session-primary-down.ready'
  $primaryRestoredPath = '/tmp/elysium-traffic-session-primary-restored'
  $sessionPidPath = '/tmp/elysium-traffic-session.pid'
  $sessionResultPath = '/tmp/elysium-traffic-session-result.json'
  $sessionErrorPath = '/tmp/elysium-traffic-session-error.txt'
  $wan1ReadyPath = '/tmp/elysium-traffic-wan1.ready'
  $wan1ReleasePath = '/tmp/elysium-traffic-wan1.release'
  $wan1PidPath = '/tmp/elysium-traffic-wan1.pid'
  $wan1ResultPath = '/tmp/elysium-traffic-wan1-result.json'
  $wan1ErrorPath = '/tmp/elysium-traffic-wan1-error.txt'
  $wan2ReadyPath = '/tmp/elysium-traffic-wan2.ready'
  $wan2ReleasePath = '/tmp/elysium-traffic-wan2.release'
  $wan2PidPath = '/tmp/elysium-traffic-wan2.pid'
  $wan2ResultPath = '/tmp/elysium-traffic-wan2-result.json'
  $wan2ErrorPath = '/tmp/elysium-traffic-wan2-error.txt'
  $resultLogPath = Join-Path $evidenceDirectory "$prefix-connection-recovery-results.json"

  Invoke-Guest -Command "ip link set eth3 master br-lan; ip link set eth3 up; rm -f /tmp/elysium-traffic-*.ready /tmp/elysium-traffic-*.release /tmp/elysium-traffic-*.pid /tmp/elysium-traffic-*-result.json /tmp/elysium-traffic-*-error.txt /tmp/elysium-traffic-session-primary-down /tmp/elysium-traffic-session-primary-restored; '$guestTrafficProbePath' session-endpoint wan1 eth5 '10.70.1.2/24' '$trafficTarget/32' '$trafficTarget`:$trafficTargetPort' '$wan1ReadyPath' '$wan1ReleasePath' '$wan1PidPath' >'$wan1ResultPath' 2>'$wan1ErrorPath' </dev/null & '$guestTrafficProbePath' session-endpoint wan2 eth6 '10.70.2.2/24' '$trafficTarget/32' '$trafficTarget`:$trafficTargetPort' '$wan2ReadyPath' '$wan2ReleasePath' '$wan2PidPath' >'$wan2ResultPath' 2>'$wan2ErrorPath' </dev/null &" | Out-Null

  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $endpointState = Invoke-Guest -Command "if test -s '$wan1ReadyPath' && test -s '$wan2ReadyPath'; then echo READY; elif test -s '$wan1ErrorPath' || test -s '$wan2ErrorPath'; then echo ERROR; cat '$wan1ErrorPath' '$wan2ErrorPath' 2>/dev/null; else echo WAITING; fi"
    if ($endpointState -eq 'READY') { break }
    if ($endpointState -match '^ERROR') { throw "The isolated WAN endpoints failed before recovery validation:`n$endpointState" }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ($endpointState -ne 'READY') { throw 'The isolated WAN endpoints did not become ready for recovery validation.' }

  $initialState = Wait-Mwan3FailoverState -WanState online -AdditionalState online -SelectedInterface wan -Phase 'session-initial-primary-selected'
  Invoke-Guest -Command "'$guestTrafficProbePath' session-client eth4 '$clientAddress/24' 192.168.1.1 '$trafficTarget`:$trafficTargetPort' '$sessionReadyPath' '$primaryDownPath' '$primaryDownReadyPath' '$primaryRestoredPath' '$sessionPidPath' >'$sessionResultPath' 2>'$sessionErrorPath' </dev/null &" | Out-Null
  do {
    $sessionReady = Invoke-Guest -Command "if test -s '$sessionReadyPath'; then cat '$sessionReadyPath'; elif test -s '$sessionErrorPath'; then echo ERROR; cat '$sessionErrorPath'; else echo WAITING; fi"
    if ($sessionReady -eq 'wan1') { break }
    if ($sessionReady -match '^ERROR') { throw "The initial session failed:`n$sessionReady" }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ($sessionReady -ne 'wan1') { throw "The initial session did not use the primary WAN: $sessionReady" }

  $null = Invoke-QmpSetLink -Name 'product1' -Up $false
  Wait-ForSsh
  $lossState = Wait-Mwan3FailoverState -WanState offline -AdditionalState online -SelectedInterface ely_wan_002 -Phase 'session-primary-lost-backup-selected'
  Invoke-Guest -Command "touch '$primaryDownPath'" | Out-Null
  do {
    $primaryDownReady = Invoke-Guest -Command "if test -s '$primaryDownReadyPath'; then cat '$primaryDownReadyPath'; elif test -s '$sessionErrorPath'; then echo ERROR; cat '$sessionErrorPath'; else echo WAITING; fi"
    if ($primaryDownReady -eq 'wan2') { break }
    if ($primaryDownReady -match '^ERROR') { throw "The post-loss session probe failed:`n$primaryDownReady" }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ($primaryDownReady -ne 'wan2') { throw "A new connection did not move to the backup WAN: $primaryDownReady" }

  $null = Invoke-QmpSetLink -Name 'product1' -Up $true
  Wait-ForSsh
  $recoveryState = Wait-Mwan3FailoverState -WanState online -AdditionalState online -SelectedInterface wan -Phase 'session-primary-recovered-primary-selected'
  Invoke-Guest -Command "touch '$primaryRestoredPath'" | Out-Null
  do {
    $sessionResultState = Invoke-Guest -Command "if test -s '$sessionResultPath'; then cat '$sessionResultPath'; elif test -s '$sessionErrorPath'; then echo ERROR; cat '$sessionErrorPath'; else echo WAITING; fi"
    if ($sessionResultState -match '^\{') { break }
    if ($sessionResultState -match '^ERROR') { throw "The recovery session failed:`n$sessionResultState" }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ($sessionResultState -notmatch '^\{') { throw 'The recovery session did not publish its result.' }
  $sessionResult = $sessionResultState | ConvertFrom-Json -ErrorAction Stop

  Invoke-Guest -Command "touch '$wan1ReleasePath' '$wan2ReleasePath'" | Out-Null
  do {
    $endpointResultsState = Invoke-Guest -Command "if test -s '$wan1ResultPath' && test -s '$wan2ResultPath'; then cat '$wan1ResultPath'; echo; cat '$wan2ResultPath'; elif test -s '$wan1ErrorPath' || test -s '$wan2ErrorPath'; then echo ERROR; cat '$wan1ErrorPath' '$wan2ErrorPath' 2>/dev/null; else echo WAITING; fi"
    if ($endpointResultsState -match '^\{.*\}\r?\n\{.*\}$') { break }
    if ($endpointResultsState -match '^ERROR') { throw "The WAN endpoints failed after recovery validation:`n$endpointResultsState" }
    Start-Sleep -Milliseconds 100
  } while ((Get-Date) -lt $deadline)
  $endpointLines = @($endpointResultsState -split "`r?`n" | Where-Object { $_ -match '^\{' })
  if ($endpointLines.Count -ne 2) { throw 'The recovery gate did not receive both endpoint results.' }
  $wan1Result = $endpointLines[0] | ConvertFrom-Json -ErrorAction Stop
  $wan2Result = $endpointLines[1] | ConvertFrom-Json -ErrorAction Stop

  if (-not $sessionResult.testOnly -or $sessionResult.initialEndpoint -ne 'wan1' -or
      $sessionResult.existingConnectionSurvivedPrimaryLoss -ne $false -or
      -not $sessionResult.existingConnectionError -or
      $sessionResult.newConnectionAfterPrimaryLossEndpoint -ne 'wan2' -or
      $sessionResult.newConnectionAfterPrimaryRecoveryEndpoint -ne 'wan1' -or
      [int]$wan1Result.acceptedConnections -ne 2 -or [int]$wan2Result.acceptedConnections -ne 1 -or
      (@($wan1Result.observedSourceAddresses) -join ' ') -ne $WanAddress -or
      (@($wan2Result.observedSourceAddresses) -join ' ') -ne $AdditionalWanAddress) {
    throw "The observed existing/new connection behavior did not match the failover contract: $sessionResultState"
  }

  $evidence = [ordered]@{
    initialState = $initialState
    lossState = $lossState
    recoveryState = $recoveryState
    session = $sessionResult
    wan1 = $wan1Result
    wan2 = $wan2Result
  }
  [IO.File]::WriteAllText($resultLogPath, ($evidence | ConvertTo-Json -Depth 10), $utf8WithoutBom)
  return [ordered]@{
    initialExistingConnectionEndpoint = 'wan1'
    existingConnectionSurvivedPrimaryLoss = $false
    existingConnectionFailure = [string]$sessionResult.existingConnectionError
    newConnectionAfterPrimaryLossEndpoint = 'wan2'
    primaryAutomaticallyRecovered = $true
    newConnectionAfterPrimaryRecoveryEndpoint = 'wan1'
    managementStayedReachable = $true
    resultLog = $resultLogPath
    states = @($initialState, $lossState, $recoveryState)
  }
}

function Test-CandidateMode {
  param(
    [Parameter(Mandatory)][ValidateSet('failover', 'balanced', 'traffic', 'connection-recovery', 'three-wan')][string]$Mode,
    [Parameter(Mandatory)][string]$OriginalNetworkHash,
    [Parameter(Mandatory)][string]$OriginalFirewallHash,
    [Parameter(Mandatory)][string]$OriginalMwan3Hash
  )
  $modeLogPath = Join-Path $evidenceDirectory "$prefix-$Mode.json"
  $uciLogPath = Join-Path $evidenceDirectory "$prefix-$Mode-uci.txt"
  $directory = "/tmp/elysium-multi-uplink-candidate-$Mode"
  Invoke-Guest -Command "rm -rf '$directory'" | Out-Null
  $probeHealthArguments = if ($Mode -eq 'three-wan') { ' eth3' } elseif ($deterministicHealth) { " '$($healthTargets[0])' '$($healthTargets[1])' '$healthReliability'" } else { '' }
  $probeOutput = Invoke-Guest -Command "'$guestProbePath' '$Mode' eth1 eth2$probeHealthArguments"
  [IO.File]::WriteAllText($modeLogPath, $probeOutput, $utf8WithoutBom)
  $probeResult = $probeOutput | ConvertFrom-Json -ErrorAction Stop
  if (-not $probeResult.testOnly -or $probeResult.mode -ne $Mode -or
      $probeResult.existingWanKernel -ne 'eth1' -or $probeResult.existingWanInterface -ne 'wan' -or
      $probeResult.additionalWanKernel -ne 'eth2' -or
      $probeResult.additionalWanInterface -notmatch '^ely_wan_[0-9]{3}$' -or
      ($Mode -eq 'three-wan' -and ($probeResult.thirdWanKernel -ne 'eth3' -or $probeResult.thirdWanInterface -notmatch '^ely_wan_[0-9]{3}$')) -or
      ($Mode -ne 'three-wan' -and ($null -ne $probeResult.thirdWanKernel -or $null -ne $probeResult.thirdWanInterface)) -or
      $probeResult.policy -notmatch '^ely_(failover|balanced)$' -or
      (@($probeResult.healthTargets) -join ' ') -ne $healthTargetText -or
      $probeResult.requiredSuccesses -ne $healthReliability -or @($probeResult.files).Count -ne 3) {
    throw "The $Mode probe returned an invalid result contract."
  }
  $newInterface = $probeResult.additionalWanInterface
  $thirdInterface = $probeResult.thirdWanInterface
  $policy = $probeResult.policy
  $existingMetric = if ($Mode -eq 'failover') { '1' } else { '1' }
  $additionalMetric = if ($Mode -in @('failover', 'connection-recovery')) { '2' } else { '1' }
  $existingWeight = if ($Mode -in @('failover', 'connection-recovery')) { '1' } elseif ($Mode -eq 'three-wan') { '5' } else { '3' }
  $additionalWeight = if ($Mode -eq 'three-wan') { '3' } else { '1' }
  $thirdWeight = '2'
  $existingProtocol = if ($Mode -in @('traffic', 'connection-recovery')) { 'static' } else { 'dhcp' }
  $additionalProtocol = if ($Mode -in @('traffic', 'connection-recovery')) { 'static' } else { 'dhcp' }
  foreach ($value in @($directory, $newInterface, $thirdInterface, $policy) | Where-Object { $_ }) {
    if ($value -notmatch '^[/A-Za-z0-9_-]+$') { throw "Unsafe candidate fact: $value" }
  }

  $validationScript = @'
set -eu
d='__DIRECTORY__'
new='__NEW_INTERFACE__'
policy='__POLICY__'
test "$(ls -ld "$d" | cut -c1-10)" = drwx------
for package in network firewall mwan3; do
  test "$(ls -l "$d/$package" | cut -c1-10)" = -rw-------
  uci -c "$d" export "$package" >/dev/null
  test -z "$(uci -c "$d" changes "$package")"
done
test "$(uci -q -c "$d" get network.wan.device)" = eth1
test "$(uci -q -c "$d" get network.wan.proto)" = '__EXISTING_PROTOCOL__'
! uci -q -c "$d" get network.wan.elysium_managed >/dev/null
test "$(uci -q -c "$d" get network.$new.device)" = eth2
test "$(uci -q -c "$d" get network.$new.proto)" = '__ADDITIONAL_PROTOCOL__'
test "$(uci -q -c "$d" get network.$new.elysium_managed)" = 1
if [ '__MODE__' = three-wan ]; then
  test "$(uci -q -c "$d" get network.__THIRD_INTERFACE__.device)" = eth3
  test "$(uci -q -c "$d" get network.__THIRD_INTERFACE__.proto)" = dhcp
  test "$(uci -q -c "$d" get network.__THIRD_INTERFACE__.elysium_managed)" = 1
fi
if [ '__MODE__' = traffic ] || [ '__MODE__' = connection-recovery ]; then
  test "$(uci -q -c "$d" get network.wan.ipaddr)" = 10.70.1.1
  test "$(uci -q -c "$d" get network.wan.netmask)" = 255.255.255.0
  test "$(uci -q -c "$d" get network.wan.gateway)" = 10.70.1.2
  test "$(uci -q -c "$d" get network.$new.ipaddr)" = 10.70.2.1
  test "$(uci -q -c "$d" get network.$new.netmask)" = 255.255.255.0
  test "$(uci -q -c "$d" get network.$new.gateway)" = 10.70.2.2
fi
uci -q -c "$d" show network | grep -F "name='br-lan'" >/dev/null
wan_zone="$(uci -q -c "$d" show firewall | sed -n "s/^\(firewall\.[^.=]*\)\.name='wan'$/\1/p")"
test "$(printf '%s\n' "$wan_zone" | sed '/^$/d' | wc -l)" -eq 1
wan_networks="$(uci -q -c "$d" get "$wan_zone.network")"
case " $wan_networks " in *" wan "*) ;; *) exit 21 ;; esac
case " $wan_networks " in *" $new "*) ;; *) exit 22 ;; esac
if [ '__MODE__' = three-wan ]; then case " $wan_networks " in *" __THIRD_INTERFACE__ "*) ;; *) exit 23 ;; esac; fi
test "$(uci -q -c "$d" get mwan3.wan.enabled)" = 1
test "$(uci -q -c "$d" get mwan3.wan.family)" = ipv4
test "$(uci -q -c "$d" get mwan3.wan.reliability)" = '__HEALTH_RELIABILITY__'
test "$(uci -q -c "$d" get mwan3.wan.track_ip)" = '__HEALTH_TARGETS__'
! uci -q -c "$d" get mwan3.wan.elysium_managed >/dev/null
test "$(uci -q -c "$d" get mwan3.$new)" = interface
test "$(uci -q -c "$d" get mwan3.$new.elysium_managed)" = 1
test "$(uci -q -c "$d" get mwan3.$new.family)" = ipv4
test "$(uci -q -c "$d" get mwan3.$new.reliability)" = '__HEALTH_RELIABILITY__'
test "$(uci -q -c "$d" get mwan3.$new.track_ip)" = '__HEALTH_TARGETS__'
if [ '__MODE__' = three-wan ]; then
  test "$(uci -q -c "$d" get mwan3.__THIRD_INTERFACE__)" = interface
  test "$(uci -q -c "$d" get mwan3.__THIRD_INTERFACE__.elysium_managed)" = 1
  test "$(uci -q -c "$d" get mwan3.__THIRD_INTERFACE__.track_ip)" = '__HEALTH_TARGETS__'
fi
test "$(uci -q -c "$d" get mwan3.wan6.family)" = ipv6
test "$(uci -q -c "$d" get mwan3.https.use_policy)" = balanced
test "$(uci -q -c "$d" get mwan3.default_rule_v6.family)" = ipv6
owned="$(uci -q -c "$d" show mwan3 | sed -n "s/^\(mwan3\.[^.]*\)\.elysium_managed='1'$/\1/p")"
expected_owned=5
[ '__MODE__' = three-wan ] && expected_owned=7
test "$(printf '%s\n' "$owned" | sed '/^$/d' | wc -l)" -eq "$expected_owned"
find_member() {
  wanted="$1"
  for section in $owned; do
    [ "$(uci -q -c "$d" get "$section")" = member ] || continue
    [ "$(uci -q -c "$d" get "$section.interface")" = "$wanted" ] && printf '%s\n' "$section"
  done
}
existing_member="$(find_member wan)"
additional_member="$(find_member "$new")"
third_member=''
[ '__MODE__' = three-wan ] && third_member="$(find_member '__THIRD_INTERFACE__')"
test "$(printf '%s\n' "$existing_member" | sed '/^$/d' | wc -l)" -eq 1
test "$(printf '%s\n' "$additional_member" | sed '/^$/d' | wc -l)" -eq 1
if [ '__MODE__' = three-wan ]; then test "$(printf '%s\n' "$third_member" | sed '/^$/d' | wc -l)" -eq 1; fi
test "$(uci -q -c "$d" get "$existing_member.metric")" = '__EXISTING_METRIC__'
test "$(uci -q -c "$d" get "$additional_member.metric")" = '__ADDITIONAL_METRIC__'
test "$(uci -q -c "$d" get "$existing_member.weight")" = '__EXISTING_WEIGHT__'
test "$(uci -q -c "$d" get "$additional_member.weight")" = '__ADDITIONAL_WEIGHT__'
if [ '__MODE__' = three-wan ]; then
  test "$(uci -q -c "$d" get "$third_member.metric")" = 1
  test "$(uci -q -c "$d" get "$third_member.weight")" = '__THIRD_WEIGHT__'
fi
test "$(uci -q -c "$d" get mwan3.$policy)" = policy
members="$(uci -q -c "$d" get mwan3.$policy.use_member)"
case " $members " in *" ${existing_member#mwan3.} "*) ;; *) exit 31 ;; esac
case " $members " in *" ${additional_member#mwan3.} "*) ;; *) exit 32 ;; esac
if [ '__MODE__' = three-wan ]; then case " $members " in *" ${third_member#mwan3.} "*) ;; *) exit 33 ;; esac; fi
test "$(uci -q -c "$d" get mwan3.ely_default_v4.use_policy)" = "$policy"
rules="$(uci -q -c "$d" show mwan3 | sed -n "s/^\(mwan3\.[^.]*\)=rule$/\1/p")"
position=0
https_position=0
elysium_position=0
default_position=0
for rule in $rules; do
  position=$((position + 1))
  [ "$rule" = mwan3.https ] && https_position=$position
  [ "$rule" = mwan3.ely_default_v4 ] && elysium_position=$position
  [ "$rule" = mwan3.default_rule_v4 ] && default_position=$position
done
test "$https_position" -gt 0
test "$elysium_position" -gt "$https_position"
test "$default_position" -gt "$elysium_position"
printf 'mode=%s\nnew=%s\npolicy=%s\nowned=%s\nrule-order=%s\n' '__MODE__' "$new" "$policy" "$(printf '%s\n' "$owned" | sed '/^$/d' | wc -l)" "$rules"
'@
  $validationScript = $validationScript.Replace('__DIRECTORY__', $directory).
    Replace('__NEW_INTERFACE__', $newInterface).
    Replace('__POLICY__', $policy).
    Replace('__EXISTING_METRIC__', $existingMetric).
    Replace('__ADDITIONAL_METRIC__', $additionalMetric).
    Replace('__EXISTING_WEIGHT__', $existingWeight).
    Replace('__ADDITIONAL_WEIGHT__', $additionalWeight).
    Replace('__THIRD_WEIGHT__', $thirdWeight).
    Replace('__THIRD_INTERFACE__', [string]$thirdInterface).
    Replace('__HEALTH_TARGETS__', $healthTargetText).
    Replace('__HEALTH_RELIABILITY__', [string]$healthReliability).
    Replace('__EXISTING_PROTOCOL__', $existingProtocol).
    Replace('__ADDITIONAL_PROTOCOL__', $additionalProtocol).
    Replace('__MODE__', $Mode)
  $validationOutput = Invoke-Guest -Command $validationScript
  $exports = Invoke-Guest -Command "for package in network firewall mwan3; do echo ===`$package===; uci -c '$directory' export `$package; done"
  [IO.File]::WriteAllText($uciLogPath, "$validationOutput`n$exports", $utf8WithoutBom)
  if ((Invoke-Guest -Command "sha256sum /etc/config/network | cut -d' ' -f1") -ne $OriginalNetworkHash -or
      (Invoke-Guest -Command "sha256sum /etc/config/firewall | cut -d' ' -f1") -ne $OriginalFirewallHash -or
      (Invoke-Guest -Command "sha256sum /etc/config/mwan3 | cut -d' ' -f1") -ne $OriginalMwan3Hash) {
    throw "The $Mode candidate changed live UCI files."
  }
  $fileHashes = @{}
  foreach ($file in @($probeResult.files)) {
    if ($file.path -notmatch '^/tmp/elysium-multi-uplink-candidate-(failover|balanced|traffic|connection-recovery|three-wan)/(network|firewall|mwan3)$' -or
        $file.sha256 -notmatch '^[0-9a-f]{64}$') { throw "The $Mode candidate file contract is unsafe." }
    $name = Split-Path -Leaf $file.path
    $actualHash = Invoke-Guest -Command "sha256sum '$($file.path)' | cut -d' ' -f1"
    if ($actualHash -ne $file.sha256) { throw "The $Mode $name candidate hash does not match the probe result." }
    $fileHashes[$name] = $actualHash
  }
  return [ordered]@{
    mode = $Mode; policy = $policy; additionalInterface = $newInterface; thirdInterface = $thirdInterface
    fileHashes = $fileHashes; validationLog = $uciLogPath; probeLog = $modeLogPath
    liveFilesUnchanged = $true; uciParsed = $true; ownedSectionCount = if ($Mode -eq 'three-wan') { 7 } else { 5 }; defaultRuleOrdered = $true
  }
}

function Test-ApplyAndRestoreMode {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Candidate,
    [Parameter(Mandatory)][string]$OriginalNetworkHash,
    [Parameter(Mandatory)][string]$OriginalFirewallHash,
    [Parameter(Mandatory)][string]$OriginalMwan3Hash
  )
  $mode = $Candidate.mode
  $newInterface = $Candidate.additionalInterface
  $thirdInterface = $Candidate.thirdInterface
  $policy = $Candidate.policy
  $directory = "/tmp/elysium-multi-uplink-candidate-$mode"
  $backupDirectory = "/tmp/elysium-multi-uplink-original-$mode"
  $runtimeLogPath = Join-Path $evidenceDirectory "$prefix-$mode-runtime.txt"
  $modeError = $null
  $restoreError = $null
  $linkRestoreError = $null
  $failoverTransitions = $null
  $balancedTraffic = $null
  $connectionRecovery = $null
  $threeWanRuntime = $null
  $transactionUndo = $null
  $transactionPrepared = $false
  $transactionApplied = $false
  $transactionStateRoot = '/etc/elysium-test/multi-uplink-transaction'
  $runtimeOutput = [Collections.Generic.List[string]]::new()
  $script:runtimeApplyAttemptCount++
  try {
    $runtimeOutput.Add((Invoke-Guest -Command "rm -rf '$backupDirectory'; mkdir -m 700 '$backupDirectory'; cp /etc/config/network /etc/config/firewall /etc/config/mwan3 '$backupDirectory/'"))
    if ($ValidateTransactionUndo) {
      $prepareTransactionOutput = Invoke-Guest -Command "rm -rf '$transactionStateRoot'; '$guestTransactionProbePath' prepare '$transactionStateRoot' /etc/config '$directory' transaction-undo-1 60"
      $prepareTransaction = $prepareTransactionOutput | ConvertFrom-Json -ErrorAction Stop
      if ($prepareTransaction.state -ne 'Prepared' -or
          $prepareTransaction.previousBundleSha256 -eq $prepareTransaction.candidateBundleSha256) {
        throw "The multi-uplink transaction was not prepared with distinct complete bundles: $prepareTransactionOutput"
      }
      $transactionPrepared = $true
      $applyTransactionOutput = Invoke-Guest -Command "'$guestTransactionProbePath' apply '$transactionStateRoot' /etc/config '$directory' 100"
      $applyTransaction = $applyTransactionOutput | ConvertFrom-Json -ErrorAction Stop
      if ($applyTransaction.state -ne 'AwaitingConfirmation' -or
          $applyTransaction.currentBundleSha256 -ne $applyTransaction.candidateBundleSha256) {
        throw "The complete multi-uplink candidate bundle was not applied: $applyTransactionOutput"
      }
      $transactionApplied = $true
      $transactionUndo = [ordered]@{
        transactionId = $applyTransaction.transactionId
        previousBundleSha256 = $applyTransaction.previousBundleSha256
        candidateBundleSha256 = $applyTransaction.candidateBundleSha256
        appliedState = $applyTransaction.state
        appliedBundleSha256 = $applyTransaction.currentBundleSha256
      }
      $runtimeOutput.Add("===transaction-prepare===`n$prepareTransactionOutput`n===transaction-apply===`n$applyTransactionOutput")
      $runtimeOutput.Add((Invoke-Guest -Command 'chmod 600 /etc/config/network /etc/config/firewall /etc/config/mwan3; sync; /sbin/fw4 check'))
    } else {
      $runtimeOutput.Add((Invoke-Guest -Command "cp '$directory/network' /etc/config/network; cp '$directory/firewall' /etc/config/firewall; cp '$directory/mwan3' /etc/config/mwan3; chmod 600 /etc/config/network /etc/config/firewall /etc/config/mwan3; sync; /sbin/fw4 check"))
    }
    $runtimeOutput.Add((Invoke-Guest -Command 'ubus call network reload'))
    Wait-ForSsh
    $thirdInterfaceWait = if ($thirdInterface) { " && ubus call network.interface.$thirdInterface status | grep -q '`"up`": true'" } else { '' }
    $waitForInterfaces = @"
for attempt in `$(seq 1 30); do
  ubus call network.interface.wan status | grep -q '"up": true' && ubus call network.interface.$newInterface status | grep -q '"up": true'$thirdInterfaceWait && exit 0
  sleep 1
done
exit 1
"@
    Invoke-Guest -Command $waitForInterfaces | Out-Null
    $runtimeOutput.Add((Invoke-Guest -Command '/etc/init.d/firewall reload'))
    $runtimeOutput.Add((Invoke-Guest -Command '/etc/init.d/mwan3 restart'))
    Start-Sleep -Seconds 2
    $wanStatus = (Invoke-Guest -Command 'ubus call network.interface.wan status') | ConvertFrom-Json -ErrorAction Stop
    $additionalStatus = (Invoke-Guest -Command "ubus call network.interface.$newInterface status") | ConvertFrom-Json -ErrorAction Stop
    $thirdStatus = if ($thirdInterface) { (Invoke-Guest -Command "ubus call network.interface.$thirdInterface status") | ConvertFrom-Json -ErrorAction Stop } else { $null }
    if (-not $wanStatus.up -or -not $additionalStatus.up -or $wanStatus.l3_device -ne 'eth1' -or $additionalStatus.l3_device -ne 'eth2' -or
        ($thirdInterface -and (-not $thirdStatus.up -or $thirdStatus.l3_device -ne 'eth3'))) {
      throw "The $mode network reload did not bring every expected WAN interface up."
    }
    $runtimeProbeScript = @'
new='__NEW_INTERFACE__'
policy='__POLICY__'
echo ===managed===
uci -q get "network.$new.elysium_managed" || true
echo ===eth1-addresses===
ip -4 addr show dev eth1 || true
echo ===eth2-addresses===
ip -4 addr show dev eth2 || true
echo ===eth3-addresses===
ip -4 addr show dev eth3 || true
echo ===firewall-eth2===
/sbin/fw4 print | grep -F 'eth2' || true
echo ===interfaces===
mwan3 interfaces || true
echo ===policies===
mwan3 policies || true
echo ===rules===
mwan3 rules || true
'@
    $runtimeProbeScript = $runtimeProbeScript.Replace('__NEW_INTERFACE__', $newInterface).Replace('__POLICY__', $policy)
    $runtimeProbe = Invoke-Guest -Command $runtimeProbeScript
    $runtimeOutput.Add($runtimeProbe)
    if ($runtimeProbe -notmatch '(?ms)^===managed===\r?\n1\r?$' -or
        $runtimeProbe -notmatch '(?ms)^===eth1-addresses===\r?\n.*?\binet\s' -or
        $runtimeProbe -notmatch '(?ms)^===eth2-addresses===\r?\n.*?\binet\s' -or
        ($thirdInterface -and $runtimeProbe -notmatch '(?ms)^===eth3-addresses===\r?\n.*?\binet\s') -or
        $runtimeProbe -notmatch '(?ms)^===firewall-eth2===\r?\n.+?eth2' -or
        $runtimeProbe -notmatch "(?ms)^===interfaces===\r?\n.*?\bwan\b" -or
        $runtimeProbe -notmatch "(?ms)^===interfaces===\r?\n.*?\b$([regex]::Escape($newInterface))\b" -or
        $runtimeProbe -notmatch "(?ms)^===policies===\r?\n.*?\b$([regex]::Escape($policy))\b" -or
        $runtimeProbe -notmatch "(?ms)^===rules===\r?\n.*?\b$([regex]::Escape($policy))\b") {
      throw "The $mode runtime probe did not expose every expected interface, firewall binding, policy, and rule."
    }
    if ($ValidateThreeWan -and $mode -eq 'three-wan') {
      $threeWanDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
      do {
        $threeWanInterfaces = Invoke-Guest -Command 'mwan3 interfaces'
        $threeWanPolicies = Invoke-Guest -Command 'mwan3 policies'
        $threeWanPolicy = [regex]::Match($threeWanPolicies, '(?ms)^ely_balanced:\r?\n(?: [^\r\n]+\r?\n)+').Value
        $threeOnline = $threeWanInterfaces -match '(?m)^ interface wan is online\b' -and
          $threeWanInterfaces -match '(?m)^ interface ely_wan_002 is online\b' -and
          $threeWanInterfaces -match '(?m)^ interface ely_wan_003 is online\b'
        $threeWeights = $threeWanPolicy -match '(?m)^ wan \(50%\)$' -and
          $threeWanPolicy -match '(?m)^ ely_wan_002 \(30%\)$' -and
          $threeWanPolicy -match '(?m)^ ely_wan_003 \(20%\)$'
        if ($threeOnline -and $threeWeights) { break }
        Start-Sleep -Seconds 1
      } while ((Get-Date) -lt $threeWanDeadline)
      if (-not $threeOnline -or -not $threeWeights) {
        throw "The three-WAN runtime did not converge to 50/30/20. Interfaces:`n$threeWanInterfaces`nPolicies:`n$threeWanPolicies"
      }
      $initialThreeInterfaces = $threeWanInterfaces
      $initialThreePolicy = $threeWanPolicy

      $null = Invoke-QmpSetLink -Name 'product1' -Up $false
      Wait-ForSsh
      $lossTimer = [Diagnostics.Stopwatch]::StartNew()
      $threeWanDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
      do {
        $lossInterfaces = Invoke-Guest -Command 'mwan3 interfaces'
        $lossPolicies = Invoke-Guest -Command 'mwan3 policies'
        $lossPolicy = [regex]::Match($lossPolicies, '(?ms)^ely_balanced:\r?\n(?: [^\r\n]+\r?\n)+').Value
        $oneOffline = $lossInterfaces -match '(?m)^ interface wan is offline\b' -and
          $lossInterfaces -match '(?m)^ interface ely_wan_002 is online\b' -and
          $lossInterfaces -match '(?m)^ interface ely_wan_003 is online\b'
        $remainingWeights = $lossPolicy -notmatch '(?m)^ wan \(' -and
          $lossPolicy -match '(?m)^ ely_wan_002 \(60%\)$' -and
          $lossPolicy -match '(?m)^ ely_wan_003 \(40%\)$'
        if ($oneOffline -and $remainingWeights) { break }
        Start-Sleep -Seconds 1
      } while ((Get-Date) -lt $threeWanDeadline)
      $lossTimer.Stop()
      if (-not $oneOffline -or -not $remainingWeights) {
        throw "The three-WAN runtime did not keep two uplinks active after one physical loss. Interfaces:`n$lossInterfaces`nPolicies:`n$lossPolicies"
      }

      $null = Invoke-QmpSetLink -Name 'product1' -Up $true
      Wait-ForSsh
      $recoveryTimer = [Diagnostics.Stopwatch]::StartNew()
      $threeWanDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
      do {
        $recoveredInterfaces = Invoke-Guest -Command 'mwan3 interfaces'
        $recoveredPolicies = Invoke-Guest -Command 'mwan3 policies'
        $recoveredPolicy = [regex]::Match($recoveredPolicies, '(?ms)^ely_balanced:\r?\n(?: [^\r\n]+\r?\n)+').Value
        $threeRecovered = $recoveredInterfaces -match '(?m)^ interface wan is online\b' -and
          $recoveredInterfaces -match '(?m)^ interface ely_wan_002 is online\b' -and
          $recoveredInterfaces -match '(?m)^ interface ely_wan_003 is online\b'
        $recoveredWeights = $recoveredPolicy -match '(?m)^ wan \(50%\)$' -and
          $recoveredPolicy -match '(?m)^ ely_wan_002 \(30%\)$' -and
          $recoveredPolicy -match '(?m)^ ely_wan_003 \(20%\)$'
        if ($threeRecovered -and $recoveredWeights) { break }
        Start-Sleep -Seconds 1
      } while ((Get-Date) -lt $threeWanDeadline)
      $recoveryTimer.Stop()
      if (-not $threeRecovered -or -not $recoveredWeights) {
        throw "The three-WAN runtime did not automatically recover the lost uplink. Interfaces:`n$recoveredInterfaces`nPolicies:`n$recoveredPolicies"
      }
      $threeWanRuntime = [ordered]@{
        onlineInterfaces = @('wan', 'ely_wan_002', 'ely_wan_003')
        weights = [ordered]@{ wan = 50; ely_wan_002 = 30; ely_wan_003 = 20 }
        interfaces = $initialThreeInterfaces
        policy = $initialThreePolicy
        onePhysicalUplinkLost = 'wan'
        remainingOnlineInterfaces = @('ely_wan_002', 'ely_wan_003')
        remainingWeights = [ordered]@{ ely_wan_002 = 60; ely_wan_003 = 40 }
        lossConvergenceMilliseconds = $lossTimer.ElapsedMilliseconds
        lostUplinkAutomaticallyRecovered = $true
        recoveryConvergenceMilliseconds = $recoveryTimer.ElapsedMilliseconds
        lossInterfaces = $lossInterfaces
        lossPolicy = $lossPolicy
        recoveredInterfaces = $recoveredInterfaces
        recoveredPolicy = $recoveredPolicy
      }
      $runtimeOutput.Add("===three-wan-runtime===`n$($threeWanRuntime | ConvertTo-Json -Depth 8)")
    }
    if ($ValidateFailover -and $mode -eq 'failover') {
      $failoverTransitions = Test-ActiveFailoverTransitions
      $runtimeOutput.Add("===active-failover-transitions===`n$($failoverTransitions | ConvertTo-Json -Depth 8)")
    }
    if ($ValidateTraffic -and $mode -eq 'traffic') {
      $wanAddress = [string]$wanStatus.'ipv4-address'[0].address
      $additionalWanAddress = [string]$additionalStatus.'ipv4-address'[0].address
      if (-not $wanAddress -or -not $additionalWanAddress) {
        throw 'The traffic gate could not resolve both runtime WAN addresses.'
      }
      $balancedTraffic = Test-ActiveBalancedTraffic -WanAddress $wanAddress -AdditionalWanAddress $additionalWanAddress
      $runtimeOutput.Add("===active-balanced-traffic===`n$($balancedTraffic | ConvertTo-Json -Depth 8)")
    }
    if ($ValidateConnectionRecovery -and $mode -eq 'connection-recovery') {
      $wanAddress = [string]$wanStatus.'ipv4-address'[0].address
      $additionalWanAddress = [string]$additionalStatus.'ipv4-address'[0].address
      if (-not $wanAddress -or -not $additionalWanAddress) {
        throw 'The connection-recovery gate could not resolve both runtime WAN addresses.'
      }
      $connectionRecovery = Test-ActiveConnectionRecovery -WanAddress $wanAddress -AdditionalWanAddress $additionalWanAddress
      $runtimeOutput.Add("===active-connection-recovery===`n$($connectionRecovery | ConvertTo-Json -Depth 8)")
    }
  } catch {
    $modeError = $_.Exception.Message
  } finally {
    if ($usesTrafficTopology) {
      try { Invoke-Guest -Command "touch /tmp/elysium-traffic-client.release /tmp/elysium-traffic-session-primary-down /tmp/elysium-traffic-session-primary-restored /tmp/elysium-traffic-wan1.release /tmp/elysium-traffic-wan2.release" | Out-Null } catch { }
    }
    if ($usesQmp) {
      try {
        $runtimeOutput.Add((Invoke-QmpSetLink -Name 'product1' -Up $true))
        $runtimeOutput.Add((Invoke-QmpSetLink -Name 'product2' -Up $true))
      } catch {
        $linkRestoreError = $_.Exception.Message
      }
    }
    try {
      if ($ValidateTransactionUndo -and $transactionPrepared) {
        $restoreAction = if ($transactionApplied -and -not $modeError) { 'undo' } else { 'recover' }
        $restoreTransactionOutput = Invoke-Guest -Command "'$guestTransactionProbePath' $restoreAction '$transactionStateRoot' /etc/config"
        $restoreTransaction = $restoreTransactionOutput | ConvertFrom-Json -ErrorAction Stop
        if ($restoreTransaction.state -ne 'RolledBack' -or
            $restoreTransaction.currentBundleSha256 -ne $restoreTransaction.previousBundleSha256) {
          throw "The multi-uplink transaction did not restore its complete previous bundle: $restoreTransactionOutput"
        }
        if ($transactionUndo) {
          $transactionUndo.undoAction = $restoreAction
          $transactionUndo.finalState = $restoreTransaction.state
          $transactionUndo.restoredBundleSha256 = $restoreTransaction.currentBundleSha256
          $transactionUndo.allThreeConfigsRestoredTogether = $true
        }
        $runtimeOutput.Add("===transaction-$restoreAction===`n$restoreTransactionOutput")
        $runtimeOutput.Add((Invoke-Guest -Command '/etc/init.d/mwan3 stop >/dev/null 2>&1 || true; sync; ubus call network reload'))
      } else {
        $runtimeOutput.Add((Invoke-Guest -Command "/etc/init.d/mwan3 stop >/dev/null 2>&1 || true; cp '$backupDirectory/network' /etc/config/network; cp '$backupDirectory/firewall' /etc/config/firewall; cp '$backupDirectory/mwan3' /etc/config/mwan3; sync; ubus call network reload"))
      }
      Wait-ForSsh
      $thirdRestoreCheck = if ($thirdInterface) { " && ! ubus call network.interface.$thirdInterface status >/dev/null 2>&1" } else { '' }
      $runtimeOutput.Add((Invoke-Guest -Command "/etc/init.d/firewall reload; for attempt in `$(seq 1 20); do ! ubus call network.interface.$newInterface status >/dev/null 2>&1$thirdRestoreCheck && exit 0; sleep 1; done; exit 1"))
      if ((Invoke-Guest -Command "sha256sum /etc/config/network | cut -d' ' -f1") -ne $OriginalNetworkHash -or
          (Invoke-Guest -Command "sha256sum /etc/config/firewall | cut -d' ' -f1") -ne $OriginalFirewallHash -or
          (Invoke-Guest -Command "sha256sum /etc/config/mwan3 | cut -d' ' -f1") -ne $OriginalMwan3Hash -or
          (Invoke-Guest -Command "! pidof mwan3track >/dev/null 2>&1; echo yes") -ne 'yes') {
        throw "The $mode runtime did not restore the exact original configuration and stopped state."
      }
      $script:runtimeRestoreSuccessCount++
    } catch {
      $restoreError = $_.Exception.Message
    }
    if ($linkRestoreError) {
      $restoreError = if ($restoreError) { "$linkRestoreError; $restoreError" } else { $linkRestoreError }
    }
    [IO.File]::WriteAllText($runtimeLogPath, ($runtimeOutput -join "`n"), $utf8WithoutBom)
  }
  if ($modeError -or $restoreError) {
    throw "The $mode apply/restore gate failed. Apply: $modeError Restore: $restoreError"
  }
  return [ordered]@{
    mode = $mode; policy = $policy; wanInterface = 'wan'; additionalInterface = $newInterface
    wanDevice = 'eth1'; additionalDevice = 'eth2'; thirdInterface = $thirdInterface; thirdDevice = if ($thirdInterface) { 'eth3' } else { $null }; allInterfacesUp = $true
    firewallAccepted = $true; mwan3Accepted = $true; liveConfigurationRestored = $true
    failoverTransitions = $failoverTransitions
    balancedTraffic = $balancedTraffic
    connectionRecovery = $connectionRecovery
    threeWanRuntime = $threeWanRuntime
    transactionUndo = $transactionUndo
    runtimeLog = $runtimeLogPath
  }
}

$process = $null
$runError = $null
$facts = [ordered]@{}
$modeResults = [Collections.Generic.List[object]]::new()
$runtimeResults = [Collections.Generic.List[object]]::new()
$script:runtimeApplyAttemptCount = 0
$script:runtimeRestoreSuccessCount = 0
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
try {
  $startArguments = $arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh
  $copyOutput = ((& scp @scpArguments -r $stagingRoot "root@127.0.0.1:$guestRepositoryRoot" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -eq 0) {
    $copyOutput += "`n" + ((& scp @scpArguments $probeFile "root@127.0.0.1:$guestProbePath" 2>&1) -join "`n")
  }
  if ($LASTEXITCODE -eq 0 -and $usesTrafficTopology) {
    $copyOutput += "`n" + ((& scp @scpArguments $trafficProbeFile "root@127.0.0.1:$guestTrafficProbePath" 2>&1) -join "`n")
  }
  if ($LASTEXITCODE -eq 0 -and $usesTransactionProbe) {
    $copyOutput += "`n" + ((& scp @scpArguments $transactionProbeFile "root@127.0.0.1:$guestTransactionProbePath" 2>&1) -join "`n")
  }
  [IO.File]::WriteAllText($transferLogPath, $copyOutput.Trim(), $utf8WithoutBom)
  if ($LASTEXITCODE -ne 0) { throw 'Failed to copy dependencies or the candidate probe into QEMU.' }
  $verified = Invoke-Guest -Command "cd '$guestRepositoryRoot' && sha256sum -c SHA256SUMS"
  if (@($verified -split "`r?`n" | Where-Object { $_ -match ': OK$' }).Count -ne $checksumLines.Count) {
    throw 'The guest did not verify every frozen dependency file.'
  }
  if ((Invoke-Guest -Command "sha256sum '$guestProbePath' | cut -d' ' -f1") -ne $probeHash) {
    throw 'The candidate probe changed during guest transfer.'
  }
  if ($usesTrafficTopology -and (Invoke-Guest -Command "sha256sum '$guestTrafficProbePath' | cut -d' ' -f1") -ne $trafficProbeHash) {
    throw 'The traffic probe changed during guest transfer.'
  }
  if ($usesTransactionProbe -and (Invoke-Guest -Command "sha256sum '$guestTransactionProbePath' | cut -d' ' -f1") -ne $transactionProbeHash) {
    throw 'The transaction probe changed during guest transfer.'
  }
  $expectedPortCount = if ($usesTrafficTopology) { 7 } elseif ($ValidateThreeWan) { 4 } else { 3 }
  $trafficProbePermission = if ($usesTrafficTopology) { "chmod 700 '$guestTrafficProbePath';" } else { '' }
  $transactionProbePermission = if ($usesTransactionProbe) { "chmod 700 '$guestTransactionProbePath';" } else { '' }
  Invoke-Guest -Command "chmod 700 '$guestProbePath'; $trafficProbePermission $transactionProbePermission test `$(find /sys/class/net -maxdepth 1 -type l -name 'eth*' | wc -l) -eq $expectedPortCount; test `$(uci -q get network.wan.device) = eth1; test -e /sys/class/net/eth2" | Out-Null

  $installOutput = (& ssh @sshArguments "apk add --no-network --repositories-file /dev/null $guestRepositoryArguments 'mwan3=2.12.0-r3'" 2>&1) -join "`n"
  [IO.File]::WriteAllText($installLogPath, $installOutput, $utf8WithoutBom)
  if ($LASTEXITCODE -ne 0 -or $installOutput -match 'UNTRUSTED signature|(?m)^ERROR:') {
    throw 'Trusted offline mwan3 installation failed.'
  }
  $facts.release = Invoke-Guest -Command '. /etc/openwrt_release; printf "%s" "$DISTRIB_RELEASE"'
  $facts.kernel = Invoke-Guest -Command 'uname -r'
  $facts.mwan3Version = Invoke-Guest -Command "apk list --installed mwan3 | sed -n 's/^mwan3-\([^ ]*\).*/\1/p'"
  if ($facts.release -ne '25.12.5' -or $facts.kernel -ne '6.12.94' -or $facts.mwan3Version -ne '2.12.0-r3') {
    throw 'The QEMU guest or installed mwan3 version does not match the frozen baseline.'
  }
  if ($usesTrafficTopology) {
    Invoke-Guest -Command "uci set network.wan.proto='static'; uci set network.wan.ipaddr='10.70.1.1'; uci set network.wan.netmask='255.255.255.0'; uci set network.wan.gateway='10.70.1.2'; uci set network.wan.peerdns='0'; uci -q delete network.wan.dns; uci commit network; sync; ubus call network reload" | Out-Null
    Wait-ForSsh
    $facts.trafficWanFixture = [ordered]@{
      wan = [ordered]@{ device = 'eth1'; address = '10.70.1.1/24'; gateway = '10.70.1.2' }
      additionalWan = [ordered]@{ device = 'eth2'; address = '10.70.2.1/24'; gateway = '10.70.2.2' }
      serviceAddress = "$trafficTarget`:$trafficTargetPort"
      temporary = $true
    }
  }
  if ($deterministicHealth) {
    $healthTargetCommands = @($healthTargets | ForEach-Object { "uci add_list mwan3.wan.track_ip='$_'" }) -join '; '
    Invoke-Guest -Command "uci -q delete mwan3.wan.track_ip; $healthTargetCommands; uci set mwan3.wan.reliability='$healthReliability'; uci commit mwan3; sync" | Out-Null
    $facts.deterministicHealthFixture = [ordered]@{
      targets = @($healthTargets)
      requiredSuccesses = $healthReliability
      isolated = $true
      productionDefaultsChanged = $false
    }
  }
  $networkHash = Invoke-Guest -Command "sha256sum /etc/config/network | cut -d' ' -f1"
  $firewallHash = Invoke-Guest -Command "sha256sum /etc/config/firewall | cut -d' ' -f1"
  $mwan3Hash = Invoke-Guest -Command "sha256sum /etc/config/mwan3 | cut -d' ' -f1"
  $modesToTest = if ($ValidateFailover) { @('failover') } elseif ($ValidateTraffic) { @('traffic') } elseif ($ValidateConnectionRecovery) { @('connection-recovery') } elseif ($ValidateThreeWan) { @('three-wan') } elseif ($ValidateTransactionUndo) { @('balanced') } else { @('failover', 'balanced') }
  foreach ($mode in $modesToTest) {
    $candidateResult = Test-CandidateMode -Mode $mode -OriginalNetworkHash $networkHash -OriginalFirewallHash $firewallHash -OriginalMwan3Hash $mwan3Hash
    $modeResults.Add($candidateResult)
    if ($ApplyAndRestore) {
      $runtimeResults.Add((Test-ApplyAndRestoreMode -Candidate $candidateResult -OriginalNetworkHash $networkHash -OriginalFirewallHash $firewallHash -OriginalMwan3Hash $mwan3Hash))
    }
  }
  if ($modeResults.Count -eq 2 -and
      ($modeResults[0].fileHashes.network -ne $modeResults[1].fileHashes.network -or
       $modeResults[0].fileHashes.firewall -ne $modeResults[1].fileHashes.firewall -or
       $modeResults[0].fileHashes.mwan3 -eq $modeResults[1].fileHashes.mwan3)) {
    throw 'Mode-specific candidates changed the wrong UCI domains.'
  }
  $facts.liveConfigHashes = [ordered]@{ network = $networkHash; firewall = $firewallHash; mwan3 = $mwan3Hash }
  $facts.mwan3ServiceNotStartedByProbe = (Invoke-Guest -Command "! pidof mwan3track >/dev/null 2>&1; echo yes") -eq 'yes'
} catch {
  $runError = $_.Exception.Message
} finally {
  if ($process -and -not $process.HasExited) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue; $null = $process.WaitForExit(10000) }
}

$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($baseImageHashAfter -ne $baseImageHashBefore -and -not $runError) { $runError = 'The official OpenWrt base image changed during validation.' }
$validationId = if ($ValidateFailover) {
  'NET-MULTI-WAN-FAILOVER-QEMU-001'
} elseif ($ValidateTraffic) {
  'NET-MULTI-WAN-TRAFFIC-QEMU-001'
} elseif ($ValidateConnectionRecovery) {
  'NET-MULTI-WAN-CONNECTION-RECOVERY-QEMU-001'
} elseif ($ValidateThreeWan) {
  'NET-MULTI-WAN-THREE-QEMU-001'
} elseif ($ValidateTransactionUndo) {
  'NET-MULTI-WAN-TXN-UNDO-QEMU-001'
} elseif ($ApplyAndRestore) { 'NET-MULTI-WAN-APPLY-QEMU-001' } else { 'NET-MULTI-WAN-UCI-QEMU-001' }
$result = [ordered]@{
  validation = $validationId; timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }; sourceRevision = $sourceRevision
  probe = [ordered]@{ bytes = $probeBytes; sha256 = $probeHash; testOnly = $true }
  trafficProbe = if ($usesTrafficTopology) { [ordered]@{ bytes = $trafficProbeBytes; sha256 = $trafficProbeHash; testOnly = $true } } else { $null }
  transactionProbe = if ($usesTransactionProbe) { [ordered]@{ bytes = $transactionProbeBytes; sha256 = $transactionProbeHash; testOnly = $true } } else { $null }
  facts = $facts; modes = @($modeResults); runtimeModes = @($runtimeResults)
  isolation = [ordered]@{
    temporaryDiskSnapshot = $true; restrictedNetworkCount = if ($usesTrafficTopology) { 1 } else { 3 }; managementBindAddress = '127.0.0.1'
    managementHostPort = $ManagementHostPort
    qmpBindAddress = if ($usesQmp) { '127.0.0.1' } else { $null }
    qmpHostPort = $qmpHostPort
    loopbackOnlyEthernetBusCount = if ($usesTrafficTopology) { 3 } else { 0 }
    loopbackOnlyEthernetBusPorts = if ($usesTrafficTopology) { @($trafficSocketPorts) } else { @() }
    isolatedNamespaceCount = if ($usesTrafficTopology) { 3 } else { 0 }
    liveConfigurationTemporarilyApplied = if ($ApplyAndRestore) { $script:runtimeApplyAttemptCount -gt 0 } else { $false }
    liveConfigurationRestored = if ($ApplyAndRestore) {
      $script:runtimeApplyAttemptCount -gt 0 -and $script:runtimeRestoreSuccessCount -eq $script:runtimeApplyAttemptCount
    } else { $null }
    baseImageHashBefore = $baseImageHashBefore; baseImageHashAfter = $baseImageHashAfter
    baseImageUnmodified = $baseImageHashBefore -eq $baseImageHashAfter; realDeviceChanged = $false
  }
  evidence = [ordered]@{ serialLog = $serialLogPath; qemuErrorLog = $qemuErrorPath; transferLog = $transferLogPath; installLog = $installLogPath }
  error = $runError
}
[IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 12), $utf8WithoutBom)
if ($runError) { throw "$runError Evidence: $resultPath" }
[pscustomobject]@{
  Validation = $result.validation; SourceRevision = $sourceRevision; ProbeSHA256 = $probeHash
  Modes = @($modeResults.mode) -join ','
  LiveConfigurationTemporarilyApplied = if ($ApplyAndRestore) { $script:runtimeApplyAttemptCount -gt 0 } else { $false }
  LiveConfigurationRestored = if ($ApplyAndRestore) {
    $script:runtimeApplyAttemptCount -gt 0 -and $script:runtimeRestoreSuccessCount -eq $script:runtimeApplyAttemptCount
  } else { $null }
  BaseImageUnmodified = $result.isolation.baseImageUnmodified; Evidence = $resultPath; Result = 'PASS'
}
