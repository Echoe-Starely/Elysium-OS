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
  [int]$ManagementHostPort
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$topologyPath = Join-Path $PSScriptRoot 'product-network-topology.json'
$initPath = Join-Path $PSScriptRoot 'fixtures\elysium-network-recovery.init'
$recoveryProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\network-role-recovery-probe'
$planProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-network-plan-probe'
$stateRoot = '/etc/elysium-test/network-recovery'
$candidatePath = '/etc/elysium-test/network-candidate.test-only'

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
if (-not $runtime -or -not $runtime.Firmware -or -not $runtime.QemuImg) {
  throw 'QEMU, qemu-img and x86-64 UEFI firmware are required.'
}
foreach ($requiredFile in @($resolvedImagePath, $initPath, $recoveryProbePath, "$recoveryProbePath.sha256", $planProbePath, "$planProbePath.sha256")) {
  if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
    throw "Required power-loss validation input is missing: $requiredFile"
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

$recoveryProbeHash = Assert-ProbeChecksum -Path $recoveryProbePath -Name 'network-role-recovery-probe'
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

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$safeRunRoot = [System.IO.Path]::GetFullPath((Join-Path $projectRoot '.tmp\qemu\power-loss-runs'))
$runDirectory = [System.IO.Path]::GetFullPath((Join-Path $safeRunRoot "$timestamp-$PID"))
$safePrefix = $safeRunRoot.TrimEnd('\') + '\'
if (-not $runDirectory.StartsWith($safePrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
  throw 'Resolved QEMU power-loss run directory escaped the project temporary root.'
}
New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
$overlayPath = Join-Path $runDirectory 'power-loss-overlay.qcow2'
$overlayCheckPath = Join-Path $runDirectory 'overlay-check.txt'

& $runtime.QemuImg create -f qcow2 -F $baseline.disk.format -b $resolvedImagePath $overlayPath
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $overlayPath -PathType Leaf)) {
  throw 'Could not create the dedicated QCOW2 power-loss overlay.'
}
$overlayInfoJson = (& $runtime.QemuImg info --output=json $overlayPath 2>&1) -join "`n"
if ($LASTEXITCODE -ne 0) {
  throw "Could not inspect the QCOW2 power-loss overlay: $overlayInfoJson"
}
$overlayInfo = $overlayInfoJson | ConvertFrom-Json -ErrorAction Stop
if ($overlayInfo.format -ne 'qcow2' -or -not $overlayInfo.'backing-filename') {
  throw 'The power-loss disk is not a QCOW2 overlay with a backing image.'
}

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$prefix = "net-txn-powerloss-qemu-$('{0:d2}' -f $PortCount)-$timestamp"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$planPath = Join-Path $evidenceDirectory "$prefix-plan.json"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"
$scenarioEvidence = [ordered]@{}
$serialLogs = [System.Collections.Generic.List[string]]::new()
$qemuErrorLogs = [System.Collections.Generic.List[string]]::new()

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

$script:process = $null
$script:bootNumber = 0
function Start-PersistentGuest {
  param([string]$Phase)
  $script:bootNumber++
  $serialLogPath = Join-Path $evidenceDirectory "$prefix-boot-$('{0:d2}' -f $script:bootNumber)-serial.log"
  $qemuErrorPath = Join-Path $evidenceDirectory "$prefix-boot-$('{0:d2}' -f $script:bootNumber)-qemu-error.log"
  $serialLogs.Add($serialLogPath)
  $qemuErrorLogs.Add($qemuErrorPath)
  $arguments = [System.Collections.Generic.List[string]]::new()
  foreach ($argument in @(
    '-name', "Elysium-Network-Power-Loss-$PortCount-Port",
    '-machine', $baseline.machine,
    '-m', [string]$baseline.memoryMiB,
    '-smp', [string]$baseline.cpus,
    '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
    '-drive', "file=$overlayPath,format=qcow2,if=$($baseline.disk.interface)",
    '-display', 'none',
    '-monitor', 'none',
    '-serial', "file:$serialLogPath"
  )) {
    $arguments.Add($argument)
  }
  foreach ($argument in @($topology.QemuArguments)) {
    $arguments.Add([string]$argument)
  }
  $startArguments = $arguments | ForEach-Object {
    if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
  }
  $script:process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh -Phase $Phase
}

function Wait-ForSsh {
  param([string]$Phase)
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($script:process.HasExited) {
      throw "QEMU exited before SSH became available during $Phase."
    }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) {
      return
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "SSH did not become available within $TimeoutSeconds seconds during $Phase."
}

function Stop-GuestAbruptly {
  if (-not $script:process -or $script:process.HasExited) {
    throw 'QEMU is not running at the requested power-loss point.'
  }
  Stop-Process -Id $script:process.Id -Force
  if (-not $script:process.WaitForExit(10000)) {
    throw 'QEMU did not exit within 10 seconds after the simulated power loss.'
  }
  $script:process = $null
}

function Invoke-Probe {
  param([string]$Arguments)
  $output = ((& ssh @sshArguments "/usr/sbin/network-role-recovery-probe $Arguments" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) {
    throw "Recovery probe failed for '$Arguments': $output"
  }
  return $output | ConvertFrom-Json -ErrorAction Stop
}

function Get-GuestHash {
  param([string]$Path)
  $hash = ((& ssh @sshArguments "sha256sum '$Path' | cut -d' ' -f1" 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $hash -notmatch '^[0-9a-f]{64}$') {
    throw "Could not read a valid SHA-256 for $Path."
  }
  return $hash
}

function Get-BootId {
  $bootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or -not $bootId) {
    throw 'Could not read the guest boot ID.'
  }
  return $bootId
}

function Prepare-And-ApplyCandidate {
  param([string]$TransactionId, [int]$Now)
  $prepared = Invoke-Probe -Arguments "prepare $stateRoot /etc/config/network '$candidateHash' '$TransactionId' 60"
  if ($prepared.state -ne 'Prepared' -or $prepared.previousConfigSha256 -ne $originalHash) {
    throw "Transaction $TransactionId did not preserve the current confirmed configuration."
  }
  & ssh @sshArguments "cp '$candidatePath' /etc/config/network" 2>$null
  if ($LASTEXITCODE -ne 0 -or (Get-GuestHash -Path '/etc/config/network') -ne $candidateHash) {
    throw "Transaction $TransactionId did not apply the candidate file."
  }
  $applied = Invoke-Probe -Arguments "mark-applied $stateRoot $Now"
  if ($applied.state -ne 'AwaitingConfirmation') {
    throw "Transaction $TransactionId did not enter awaiting confirmation."
  }
}

function Read-BootRecoveryResult {
  param([string]$Scenario)
  $json = ((& ssh @sshArguments "cat '$stateRoot/boot-recovery-result.json'" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) {
    $errorLog = ((& ssh @sshArguments "cat '$stateRoot/boot-recovery-error.log'" 2>&1) -join "`n").Trim()
    throw "Boot recovery result is unavailable for $Scenario. Error: $errorLog"
  }
  $path = Join-Path $evidenceDirectory "$prefix-$Scenario.json"
  [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
  return [ordered]@{ path = $path; result = ($json | ConvertFrom-Json -ErrorAction Stop) }
}

$runError = $null
$originalHash = $null
$candidateHash = $null
$recoveryStart = $null
$networkStart = $null
try {
  Start-PersistentGuest -Phase 'initial persistent-overlay boot'
  $initialBootId = Get-BootId

  & scp @scpArguments $recoveryProbePath 'root@127.0.0.1:/usr/sbin/network-role-recovery-probe' 2>$null
  & scp @scpArguments $planProbePath 'root@127.0.0.1:/tmp/openwrt-network-plan-probe' 2>$null
  & scp @scpArguments $initPath 'root@127.0.0.1:/etc/init.d/elysium-network-recovery' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not install the test-only recovery inputs.'
  }
  & ssh @sshArguments 'mkdir -p /etc/elysium-test && chmod 700 /usr/sbin/network-role-recovery-probe /tmp/openwrt-network-plan-probe && chmod 755 /etc/init.d/elysium-network-recovery && /etc/init.d/elysium-network-recovery enable' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not enable the test-only early recovery service.'
  }
  if ((Get-GuestHash -Path '/usr/sbin/network-role-recovery-probe') -ne $recoveryProbeHash -or (Get-GuestHash -Path '/tmp/openwrt-network-plan-probe') -ne $planProbeHash) {
    throw 'A guest test probe did not match its host SHA-256.'
  }

  $recoveryStart = ((& ssh @sshArguments "sed -n 's/^START=//p' /etc/init.d/elysium-network-recovery" 2>$null) -join '').Trim()
  $networkStart = ((& ssh @sshArguments "sed -n 's/^START=//p' /etc/init.d/network" 2>$null) -join '').Trim()
  if (-not $recoveryStart -or -not $networkStart -or [int]$recoveryStart -ge [int]$networkStart) {
    throw "Recovery service must start before network. Observed recovery=$recoveryStart, network=$networkStart."
  }

  & ssh @sshArguments 'cp /etc/config/network /etc/elysium-test/network-original.test-only' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not preserve the original test network configuration.'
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
  $plan.uciBatch | & ssh @sshArguments 'uci -q batch' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not render the candidate network file.'
  }
  & ssh @sshArguments "cp /etc/config/network '$candidatePath' && cp /etc/elysium-test/network-original.test-only /etc/config/network && sync" 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not persist the original and candidate test configurations.'
  }
  $candidateHash = Get-GuestHash -Path $candidatePath
  if ($candidateHash -eq $originalHash -or (Get-GuestHash -Path '/etc/config/network') -ne $originalHash) {
    throw 'Candidate and original network configurations were not prepared correctly.'
  }

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-awaiting-1' -Now 100
  & ssh @sshArguments 'sync' 2>$null
  Stop-GuestAbruptly
  Start-PersistentGuest -Phase 'awaiting-confirmation power-loss recovery'
  $awaitingBootId = Get-BootId
  $awaitingEvidence = Read-BootRecoveryResult -Scenario 'awaiting-confirmation'
  $awaitingHash = Get-GuestHash -Path '/etc/config/network'
  if ($awaitingHash -ne $originalHash -or $awaitingEvidence.result.action -ne 'recover-restored' -or $awaitingEvidence.result.state -ne 'RolledBack') {
    throw 'Power loss during awaiting confirmation did not restore the confirmed configuration.'
  }
  $scenarioEvidence.awaitingConfirmation = [ordered]@{ bootId = $awaitingBootId; configSha256 = $awaitingHash; evidence = $awaitingEvidence.path; status = 'PASS' }

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-required-2' -Now 200
  $required = Invoke-Probe -Arguments "require-rollback $stateRoot"
  if ($required.state -ne 'RollbackRequired') {
    throw 'The rollback-required fault point was not persisted.'
  }
  & ssh @sshArguments 'sync' 2>$null
  Stop-GuestAbruptly
  Start-PersistentGuest -Phase 'rollback-required power-loss recovery'
  $requiredBootId = Get-BootId
  $requiredEvidence = Read-BootRecoveryResult -Scenario 'rollback-required'
  $requiredHash = Get-GuestHash -Path '/etc/config/network'
  if ($requiredHash -ne $originalHash -or $requiredEvidence.result.action -ne 'recover-restored' -or $requiredEvidence.result.state -ne 'RolledBack') {
    throw 'Power loss after persisting rollback intent did not restore the confirmed configuration.'
  }
  $scenarioEvidence.rollbackRequired = [ordered]@{ bootId = $requiredBootId; configSha256 = $requiredHash; evidence = $requiredEvidence.path; status = 'PASS' }

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-restored-3' -Now 300
  $requiredBeforeRestore = Invoke-Probe -Arguments "require-rollback $stateRoot"
  $restoredOnly = Invoke-Probe -Arguments "restore-file-only $stateRoot /etc/config/network"
  if ($requiredBeforeRestore.state -ne 'RollbackRequired' -or $restoredOnly.state -ne 'RollbackRequired' -or (Get-GuestHash -Path '/etc/config/network') -ne $originalHash) {
    throw 'The restored-file-before-terminal fault point was not established.'
  }
  & ssh @sshArguments 'sync' 2>$null
  Stop-GuestAbruptly
  Start-PersistentGuest -Phase 'restored-file power-loss recovery'
  $restoredBootId = Get-BootId
  $restoredEvidence = Read-BootRecoveryResult -Scenario 'restored-before-terminal'
  $restoredHash = Get-GuestHash -Path '/etc/config/network'
  if ($restoredHash -ne $originalHash -or $restoredEvidence.result.action -ne 'recover-restored' -or $restoredEvidence.result.state -ne 'RolledBack') {
    throw 'Power loss after file restoration but before terminal journal did not complete idempotently.'
  }
  $scenarioEvidence.restoredBeforeTerminal = [ordered]@{ bootId = $restoredBootId; configSha256 = $restoredHash; evidence = $restoredEvidence.path; status = 'PASS' }

  Prepare-And-ApplyCandidate -TransactionId 'powerloss-committed-4' -Now 400
  $committed = Invoke-Probe -Arguments "confirm $stateRoot 420"
  if ($committed.state -ne 'Committed') {
    throw 'The committed power-loss fault point was not persisted.'
  }
  & ssh @sshArguments 'sync' 2>$null
  Stop-GuestAbruptly
  Start-PersistentGuest -Phase 'committed power-loss restart'
  $committedBootId = Get-BootId
  $committedEvidence = Read-BootRecoveryResult -Scenario 'committed'
  $committedHash = Get-GuestHash -Path '/etc/config/network'
  if ($committedHash -ne $candidateHash -or $committedEvidence.result.action -ne 'recover-terminal' -or $committedEvidence.result.state -ne 'Committed') {
    throw 'Power loss after commit did not preserve the confirmed candidate.'
  }
  $scenarioEvidence.committed = [ordered]@{ bootId = $committedBootId; configSha256 = $committedHash; evidence = $committedEvidence.path; status = 'PASS' }

  $distinctBootIds = @($initialBootId, $awaitingBootId, $requiredBootId, $restoredBootId, $committedBootId) | Select-Object -Unique
  if (@($distinctBootIds).Count -ne 5) {
    throw 'Power-loss scenarios did not produce five distinct kernel boot IDs.'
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
[System.IO.File]::WriteAllText($overlayCheckPath, $overlayCheckOutput, [System.Text.UTF8Encoding]::new($false))
if ($overlayCheckExitCode -ne 0 -and -not $runError) {
  $runError = "The reusable QCOW2 overlay failed qemu-img check with exit code $overlayCheckExitCode."
}
$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$baseImageUnmodified = $baseImageHashAfter -eq $baseImageHashBefore
if (-not $baseImageUnmodified -and -not $runError) {
  $runError = 'The official OpenWrt base image changed during power-loss validation.'
}
$result = [ordered]@{
  validation = 'NET-TXN-POWERLOSS-QEMU-001'
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  portCount = $PortCount
  selectedWan = $SelectedWan
  startOrder = [ordered]@{ recovery = $recoveryStart; network = $networkStart; recoveryRunsFirst = $recoveryStart -and $networkStart -and [int]$recoveryStart -lt [int]$networkStart }
  hashes = [ordered]@{ original = $originalHash; candidate = $candidateHash }
  scenarios = $scenarioEvidence
  abruptTerminationCount = @($scenarioEvidence.Keys).Count
  reusableOverlay = [ordered]@{ path = $overlayPath; format = $overlayInfo.format; backingFile = $overlayInfo.'backing-filename'; checkExitCode = $overlayCheckExitCode; checkEvidence = $overlayCheckPath }
  recoveryProbeSha256 = $recoveryProbeHash
  networkPlanProbeSha256 = $planProbeHash
  networksRestricted = $true
  managementBindAddress = '127.0.0.1'
  baseImageHashBefore = $baseImageHashBefore
  baseImageHashAfter = $baseImageHashAfter
  baseImageUnmodified = $baseImageUnmodified
  evidence = [ordered]@{ plan = $planPath; serialLogs = $serialLogs; qemuErrorLogs = $qemuErrorLogs }
  error = $runError
}
[System.IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))
if ($runError) {
  throw "$runError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $result.validation
  AwaitingConfirmation = 'PASS'
  RollbackRequired = 'PASS'
  RestoredBeforeTerminal = 'PASS'
  Committed = 'PASS'
  AbruptTerminations = $result.abruptTerminationCount
  OverlayConsistency = 'PASS'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
