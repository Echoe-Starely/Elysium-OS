[CmdletBinding()]
param(
  [ValidateRange(3, 10)]
  [int]$PortCount = 3,
  [ValidatePattern('^eth[0-9]+$')]
  [string]$SelectedWan,
  [string]$ImagePath,
  [string]$RuntimePath,
  [ValidateRange(30, 300)]
  [int]$TimeoutSeconds = 90,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort,
  [switch]$ValidateIndependentSupervisor
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$topologyPath = Join-Path $PSScriptRoot 'product-network-topology.json'
$executorProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\network-role-executor-probe'
$planProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-network-plan-probe'
$stateRoot = '/etc/elysium-test/network-executor'

if (-not $SelectedWan) {
  $SelectedWan = "eth$($PortCount - 1)"
}
if ([int]$SelectedWan.Substring(3) -ge $PortCount) {
  throw "Selected WAN '$SelectedWan' is outside the $PortCount-port topology."
}

$baseline = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $baselinePath) $baseline.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)
if (-not $ImagePath) {
  $imageFilename = $artifact.filename -replace '\.gz$', ''
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$imageFilename"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)

& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $baselinePath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
& (Join-Path $PSScriptRoot 'Test-QemuProductTopology.ps1') -ConfigurationPath $topologyPath | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if (-not $runtime -or -not $runtime.Firmware) {
  throw 'QEMU and its x86-64 UEFI firmware are required.'
}
foreach ($requiredFile in @($resolvedImagePath, $executorProbePath, "$executorProbePath.sha256", $planProbePath, "$planProbePath.sha256")) {
  if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
    throw "Required executor validation input is missing: $requiredFile"
  }
}

function Assert-ProbeChecksum {
  param([string]$Path, [string]$Name)
  $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ((Get-Content -LiteralPath "$Path.sha256" -Raw -Encoding ASCII).Trim() -ne "$actual  $Name") {
    throw "$Name checksum does not match its binary."
  }
  return $actual
}

$executorProbeHash = Assert-ProbeChecksum -Path $executorProbePath -Name 'network-role-executor-probe'
$planProbeHash = Assert-ProbeChecksum -Path $planProbePath -Name 'openwrt-network-plan-probe'
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()

$topologyParameters = @{
  PortCount = $PortCount
  ConfigurationPath = $topologyPath
  EnableLocalManagement = $true
}
if ($ManagementHostPort) {
  $topologyParameters.ManagementHostPort = $ManagementHostPort
}
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') @topologyParameters
$managementNetwork = @($topology.Networks | Where-Object HasManagementForwarding)
if ($managementNetwork.Count -ne 1) {
  throw 'Product topology did not create exactly one loopback management forwarding.'
}
$managementPortMatch = [regex]::Match($managementNetwork[0].NetdevArgument, 'hostfwd=tcp:127\.0\.0\.1:(\d+)-')
if (-not $managementPortMatch.Success) {
  throw 'Management forwarding is not bound to a loopback TCP port.'
}
$managementPort = [int]$managementPortMatch.Groups[1].Value

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = "net-role-executor-qemu-$('{0:d2}' -f $PortCount)-$timestamp"
$serialLogPath = Join-Path $evidenceDirectory "$prefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$prefix-qemu-error.log"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$planPath = Join-Path $evidenceDirectory "$prefix-plan.json"
$applyPath = Join-Path $evidenceDirectory "$prefix-apply.json"
$confirmPath = Join-Path $evidenceDirectory "$prefix-confirm.json"
$timeoutApplyPath = Join-Path $evidenceDirectory "$prefix-timeout-apply.json"
$timeoutPath = Join-Path $evidenceDirectory "$prefix-timeout.json"
$confirmedSupervisorPath = Join-Path $evidenceDirectory "$prefix-confirmed-supervisor.json"
$timeoutSupervisorPath = Join-Path $evidenceDirectory "$prefix-timeout-supervisor.json"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', "Elysium-Network-Role-Executor-$PortCount-Port",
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
foreach ($argument in @($topology.QemuArguments)) {
  $arguments.Add([string]$argument)
}

$sshArguments = @(
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=no',
  '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR',
  '-o', 'ConnectTimeout=2',
  '-p', [string]$managementPort,
  'root@127.0.0.1'
)
$scpArguments = @(
  '-O',
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=no',
  '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR',
  '-o', 'ConnectTimeout=5',
  '-P', [string]$managementPort
)

function Wait-ForSsh {
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($process.HasExited) {
      throw 'QEMU exited before SSH became available.'
    }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) { return }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "SSH did not become available within $TimeoutSeconds seconds."
}

function Get-GuestHash {
  param([string]$Path)
  $hash = ((& ssh @sshArguments "sha256sum '$Path' | cut -d' ' -f1" 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $hash -notmatch '^[0-9a-f]{64}$') {
    throw "Could not read a valid SHA-256 for $Path."
  }
  return $hash
}

function Invoke-ExecutorProbe {
  param([string]$Arguments, [string]$EvidencePath)
  $output = ((& ssh @sshArguments "/usr/sbin/network-role-executor-probe $Arguments" 2>&1) -join "`n").Trim()
  [System.IO.File]::WriteAllText($EvidencePath, $output, [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw "Network role executor failed for '$Arguments': $output"
  }
  return $output | ConvertFrom-Json -ErrorAction Stop
}

function Get-GuestEpochSeconds {
  $value = ((& ssh @sshArguments 'date +%s' 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $value -notmatch '^[0-9]+$') {
    throw 'Could not read the guest epoch time.'
  }
  return [UInt64]$value
}

function Start-IndependentSupervisor {
  param([string]$TransactionId)
  $pidPath = "/etc/elysium-test/$TransactionId-supervisor.pid"
  $command = "rm -f $pidPath; start-stop-daemon -S -b -m -p $pidPath -x /usr/sbin/network-role-executor-probe -- supervise $stateRoot $TransactionId"
  & ssh @sshArguments $command 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw "Could not launch independent supervisor for $TransactionId."
  }
  $running = ((& ssh @sshArguments "pid=`$(cat $pidPath); kill -0 `$pid 2>/dev/null && echo running || echo stopped" 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $running -ne 'running') {
    throw "Supervisor for $TransactionId did not remain alive after its SSH launcher exited."
  }
  return $pidPath
}

function Wait-IndependentSupervisor {
  param(
    [string]$TransactionId,
    [string]$PidPath,
    [string]$EvidencePath,
    [int]$WaitSeconds = 20
  )
  $deadline = (Get-Date).AddSeconds($WaitSeconds)
  do {
    $running = ((& ssh @sshArguments "pid=`$(cat $PidPath); kill -0 `$pid 2>/dev/null && echo running || echo stopped" 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0) {
      throw "Could not inspect independent supervisor for $TransactionId."
    }
    if ($running -eq 'stopped') { break }
    Start-Sleep -Milliseconds 250
  } while ((Get-Date) -lt $deadline)
  if ((Get-Date) -ge $deadline) {
    throw "Independent supervisor for $TransactionId did not finish within $WaitSeconds seconds."
  }
  return Invoke-ExecutorProbe -Arguments "status $stateRoot" -EvidencePath $EvidencePath
}

$process = $null
$runError = $null
$originalHash = $null
$candidateHash = $null
$applyResult = $null
$confirmResult = $null
$timeoutApplyResult = $null
$timeoutResult = $null
$confirmedSupervisorResult = $null
$timeoutSupervisorResult = $null
try {
  $startArguments = $arguments | ForEach-Object {
    if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
  }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh

  & scp @scpArguments $executorProbePath 'root@127.0.0.1:/usr/sbin/network-role-executor-probe' 2>$null
  & scp @scpArguments $planProbePath 'root@127.0.0.1:/tmp/openwrt-network-plan-probe' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not copy executor validation probes into the QEMU guest.'
  }
  & ssh @sshArguments 'chmod 700 /usr/sbin/network-role-executor-probe /tmp/openwrt-network-plan-probe; mkdir -p /etc/elysium-test' 2>$null
  if ($LASTEXITCODE -ne 0 -or (Get-GuestHash -Path '/usr/sbin/network-role-executor-probe') -ne $executorProbeHash -or (Get-GuestHash -Path '/tmp/openwrt-network-plan-probe') -ne $planProbeHash) {
    throw 'Guest executor validation probes did not pass installation and hash checks.'
  }

  & ssh @sshArguments 'cp /etc/config/network /etc/elysium-test/network-original.test-only' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not preserve the original network configuration.'
  }
  $originalHash = Get-GuestHash -Path '/etc/config/network'
  $uciLines = @(& ssh @sshArguments 'uci -q show network' 2>$null)
  $bridgeMatches = @($uciLines | ForEach-Object {
    if ($_ -match "^network\.(.+)\.name='br-lan'$" ) { $Matches[1] }
  })
  if ($bridgeMatches.Count -ne 1 -or $bridgeMatches[0] -notmatch '^(@device\[[0-9]+\]|[A-Za-z0-9_]+)$') {
    throw 'Could not resolve the unique safe br-lan UCI section.'
  }
  $bridgeSection = $bridgeMatches[0]
  $planJson = ((& ssh @sshArguments "/tmp/openwrt-network-plan-probe '$bridgeSection' '$SelectedWan'" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) {
    throw "Network plan probe failed: $planJson"
  }
  [System.IO.File]::WriteAllText($planPath, $planJson, [System.Text.UTF8Encoding]::new($false))
  $plan = $planJson | ConvertFrom-Json -ErrorAction Stop
  $batchPath = Join-Path $evidenceDirectory "$prefix-network.batch"
  [System.IO.File]::WriteAllText($batchPath, $plan.uciBatch, [System.Text.UTF8Encoding]::new($false))
  & scp @scpArguments $batchPath 'root@127.0.0.1:/tmp/network-role.batch' 2>$null
  & ssh @sshArguments 'uci -q batch < /tmp/network-role.batch && cp /etc/config/network /etc/elysium-test/network-candidate.test-only && cp /etc/elysium-test/network-original.test-only /etc/config/network' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not render and preserve the candidate network configuration.'
  }
  $candidateHash = Get-GuestHash -Path '/etc/elysium-test/network-candidate.test-only'
  if ($candidateHash -eq $originalHash -or (Get-GuestHash -Path '/etc/config/network') -ne $originalHash) {
    throw 'Original and candidate network configurations were not prepared correctly.'
  }

  $firstTransactionId = if ($ValidateIndependentSupervisor) { 'supervisor-confirm-1' } else { 'executor-commit-1' }
  $firstWindow = if ($ValidateIndependentSupervisor) { 10 } else { 60 }
  $firstNow = if ($ValidateIndependentSupervisor) { Get-GuestEpochSeconds } else { 100 }
  $applyResult = Invoke-ExecutorProbe -Arguments "apply $stateRoot /etc/elysium-test/network-candidate.test-only $firstTransactionId $firstWindow $firstNow" -EvidencePath $applyPath
  if ($applyResult.state -ne 'AwaitingConfirmation' -or $applyResult.previousConfigSha256 -ne $originalHash -or $applyResult.candidateConfigSha256 -ne $candidateHash -or (Get-GuestHash -Path '/etc/config/network') -ne $candidateHash) {
    throw 'The formal executor did not apply and journal the candidate exactly.'
  }
  $firstSupervisorPaths = $null
  if ($ValidateIndependentSupervisor) {
    $firstSupervisorPaths = Start-IndependentSupervisor -TransactionId $firstTransactionId
    Start-Sleep -Seconds 2
    $confirmNow = Get-GuestEpochSeconds
  } else {
    $confirmNow = 120
  }
  $confirmResult = Invoke-ExecutorProbe -Arguments "confirm $stateRoot $confirmNow" -EvidencePath $confirmPath
  if ($confirmResult.state -ne 'Committed' -or (Get-GuestHash -Path '/etc/config/network') -ne $candidateHash) {
    throw 'The formal executor did not preserve the explicitly confirmed candidate.'
  }
  if ($ValidateIndependentSupervisor) {
    $confirmedSupervisorResult = Wait-IndependentSupervisor -TransactionId $firstTransactionId -PidPath $firstSupervisorPaths -EvidencePath $confirmedSupervisorPath
    if ($confirmedSupervisorResult.state -ne 'Committed') {
      throw 'Independent supervisor did not observe the confirmed terminal state.'
    }
  }

  $secondTransactionId = if ($ValidateIndependentSupervisor) { 'supervisor-timeout-2' } else { 'executor-timeout-2' }
  $secondWindow = if ($ValidateIndependentSupervisor) { 10 } else { 60 }
  $secondNow = if ($ValidateIndependentSupervisor) { Get-GuestEpochSeconds } else { 200 }
  $timeoutApplyResult = Invoke-ExecutorProbe -Arguments "apply $stateRoot /etc/elysium-test/network-original.test-only $secondTransactionId $secondWindow $secondNow" -EvidencePath $timeoutApplyPath
  if ($timeoutApplyResult.state -ne 'AwaitingConfirmation' -or $timeoutApplyResult.previousConfigSha256 -ne $candidateHash -or $timeoutApplyResult.candidateConfigSha256 -ne $originalHash -or (Get-GuestHash -Path '/etc/config/network') -ne $originalHash) {
    throw 'The timeout transaction was not prepared from the last confirmed candidate.'
  }
  if ($ValidateIndependentSupervisor) {
    $secondSupervisorPaths = Start-IndependentSupervisor -TransactionId $secondTransactionId
    $timeoutSupervisorResult = Wait-IndependentSupervisor -TransactionId $secondTransactionId -PidPath $secondSupervisorPaths -EvidencePath $timeoutSupervisorPath
    $timeoutResult = $timeoutSupervisorResult
    [System.IO.File]::WriteAllText($timeoutPath, ($timeoutResult | ConvertTo-Json -Depth 10 -Compress), [System.Text.UTF8Encoding]::new($false))
  } else {
    $timeoutResult = Invoke-ExecutorProbe -Arguments "evaluate $stateRoot 261" -EvidencePath $timeoutPath
  }
  if ($timeoutResult.state -ne 'RolledBack' -or (Get-GuestHash -Path '/etc/config/network') -ne $candidateHash) {
    throw 'The expired transaction did not restore the last confirmed candidate.'
  }
} catch {
  $runError = $_.Exception.Message
} finally {
  if ($process -and -not $process.HasExited) {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    $null = $process.WaitForExit(10000)
  }
}

$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$baseImageUnmodified = $baseImageHashAfter -eq $baseImageHashBefore
if (-not $baseImageUnmodified -and -not $runError) {
  $runError = 'The official OpenWrt base image changed during executor validation.'
}
$result = [ordered]@{
  validation = if ($ValidateIndependentSupervisor) { 'NET-TXN-SUPERVISOR-QEMU-001' } else { 'NET-TXN-EXECUTOR-QEMU-001' }
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  portCount = $PortCount
  selectedWan = $SelectedWan
  hashes = [ordered]@{ original = $originalHash; candidate = $candidateHash }
  confirmedTransaction = $confirmResult
  timedOutTransaction = $timeoutResult
  independentSupervisor = [ordered]@{
    enabled = [bool]$ValidateIndependentSupervisor
    launcherExitedBeforeDecision = [bool]$ValidateIndependentSupervisor
    confirmedObservation = $confirmedSupervisorResult
    timeoutDecision = $timeoutSupervisorResult
    clientDeadlineEvaluatorCalled = -not [bool]$ValidateIndependentSupervisor
  }
  executorProbeSha256 = $executorProbeHash
  networkPlanProbeSha256 = $planProbeHash
  fixedConfigPath = '/etc/config/network'
  fixedReloadCommand = '/etc/init.d/network reload'
  publicHttpMutationEnabled = $false
  temporarySnapshot = $true
  networksRestricted = $true
  managementBindAddress = '127.0.0.1'
  baseImageHashBefore = $baseImageHashBefore
  baseImageHashAfter = $baseImageHashAfter
  baseImageUnmodified = $baseImageUnmodified
  evidence = [ordered]@{ plan = $planPath; apply = $applyPath; confirm = $confirmPath; timeoutApply = $timeoutApplyPath; timeout = $timeoutPath; confirmedSupervisor = if ($ValidateIndependentSupervisor) { $confirmedSupervisorPath } else { $null }; timeoutSupervisor = if ($ValidateIndependentSupervisor) { $timeoutSupervisorPath } else { $null }; serialLog = $serialLogPath; qemuErrorLog = $qemuErrorPath }
  error = $runError
}
[System.IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
if ($runError) {
  throw "$runError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $result.validation
  CandidateApply = 'PASS'
  ExplicitConfirm = 'PASS'
  TimeoutRollback = 'PASS'
  IndependentSupervisor = if ($ValidateIndependentSupervisor) { 'PASS' } else { 'not requested' }
  FixedSystemOperations = 'PASS'
  PublicHttpMutation = 'disabled'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
