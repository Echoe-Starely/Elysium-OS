[CmdletBinding()]
param(
  [ValidateRange(2, 10)]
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
foreach ($requiredFile in @($resolvedImagePath, $initPath, $recoveryProbePath, "$recoveryProbePath.sha256", $planProbePath, "$planProbePath.sha256")) {
  if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
    throw "Required recovery validation input is missing: $requiredFile"
  }
}

function Assert-ProbeChecksum {
  param([string]$Path, [string]$Name)
  $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  $line = (Get-Content -LiteralPath "$Path.sha256" -Raw -Encoding ASCII).Trim()
  if ($line -ne "$actual  $Name") {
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

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = "net-txn-recovery-qemu-$('{0:d2}' -f $PortCount)-$timestamp"
$serialLogPath = Join-Path $evidenceDirectory "$prefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$prefix-qemu-error.log"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$planPath = Join-Path $evidenceDirectory "$prefix-plan.json"
$rollbackBootPath = Join-Path $evidenceDirectory "$prefix-rollback-boot.json"
$retryBootPath = Join-Path $evidenceDirectory "$prefix-retry-boot.json"
$committedBootPath = Join-Path $evidenceDirectory "$prefix-committed-boot.json"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', "Elysium-Network-Restart-Recovery-$PortCount-Port",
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
  param([string]$Phase)
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($process.HasExited) {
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

function Restart-Guest {
  param([string]$Phase, [string]$PreviousBootId)
  & ssh @sshArguments 'reboot' 2>$null
  $disconnectDeadline = (Get-Date).AddSeconds(20)
  do {
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -ne 0) {
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $disconnectDeadline)
  if ($LASTEXITCODE -eq 0) {
    throw "Guest did not disconnect during $Phase."
  }
  Wait-ForSsh -Phase $Phase
  $bootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
  if (-not $bootId -or $bootId -eq $PreviousBootId) {
    throw "Kernel boot ID did not change during $Phase."
  }
  return $bootId
}

function Copy-FromGuest {
  param([string]$RemotePath, [string]$LocalPath)
  & scp @scpArguments "root@127.0.0.1:$RemotePath" $LocalPath 2>$null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $LocalPath -PathType Leaf)) {
    throw "Could not copy $RemotePath from the QEMU guest."
  }
}

$process = $null
$runError = $null
$initialBootId = $null
$rollbackBootId = $null
$retryBootId = $null
$committedBootId = $null
$originalHash = $null
$candidateHash = $null
$rollbackHash = $null
$retryHash = $null
$committedHash = $null
$recoveryStart = $null
$networkStart = $null
try {
  $startArguments = $arguments | ForEach-Object {
    if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
  }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh -Phase 'initial boot'
  $initialBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()

  & scp @scpArguments $recoveryProbePath 'root@127.0.0.1:/usr/sbin/network-role-recovery-probe' 2>$null
  & scp @scpArguments $planProbePath 'root@127.0.0.1:/tmp/openwrt-network-plan-probe' 2>$null
  & scp @scpArguments $initPath 'root@127.0.0.1:/etc/init.d/elysium-network-recovery' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not install the test-only recovery inputs in the QEMU guest.'
  }
  & ssh @sshArguments 'chmod 700 /usr/sbin/network-role-recovery-probe /tmp/openwrt-network-plan-probe; chmod 755 /etc/init.d/elysium-network-recovery; /etc/init.d/elysium-network-recovery enable' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not enable the test-only early recovery service.'
  }
  $remoteRecoveryHash = ((& ssh @sshArguments "sha256sum /usr/sbin/network-role-recovery-probe | cut -d' ' -f1" 2>$null) -join '').Trim()
  $remotePlanHash = ((& ssh @sshArguments "sha256sum /tmp/openwrt-network-plan-probe | cut -d' ' -f1" 2>$null) -join '').Trim()
  if ($remoteRecoveryHash -ne $recoveryProbeHash -or $remotePlanHash -ne $planProbeHash) {
    throw 'A guest test probe did not match its host SHA-256.'
  }

  $recoveryStart = ((& ssh @sshArguments "sed -n 's/^START=//p' /etc/init.d/elysium-network-recovery" 2>$null) -join '').Trim()
  $networkStart = ((& ssh @sshArguments "sed -n 's/^START=//p' /etc/init.d/network" 2>$null) -join '').Trim()
  if (-not $recoveryStart -or -not $networkStart -or [int]$recoveryStart -ge [int]$networkStart) {
    throw "Recovery service must start before network. Observed recovery=$recoveryStart, network=$networkStart."
  }

  & ssh @sshArguments 'cp /etc/config/network /tmp/network.original' 2>$null
  $originalHash = ((& ssh @sshArguments "sha256sum /tmp/network.original | cut -d' ' -f1" 2>$null) -join '').Trim()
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
    throw 'Could not render the candidate network file in the guest.'
  }
  & ssh @sshArguments 'cp /etc/config/network /tmp/network.candidate; cp /tmp/network.original /etc/config/network' 2>$null
  $candidateHash = ((& ssh @sshArguments "sha256sum /tmp/network.candidate | cut -d' ' -f1" 2>$null) -join '').Trim()
  if (-not $candidateHash -or $candidateHash -eq $originalHash) {
    throw 'Candidate network configuration did not differ from the last confirmed configuration.'
  }

  $prepareOutput = ((& ssh @sshArguments "/usr/sbin/network-role-recovery-probe prepare /etc/elysium-test/network-recovery /etc/config/network '$candidateHash' restart-rollback-1 60" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0 -or ($prepareOutput | ConvertFrom-Json).state -ne 'Prepared') {
    throw "Could not persist the previous configuration before candidate application: $prepareOutput"
  }
  & ssh @sshArguments 'cp /tmp/network.candidate /etc/elysium-test/network-recovery/candidate.test-only; cp /etc/elysium-test/network-recovery/candidate.test-only /etc/config/network' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not persist and apply the first test candidate.'
  }
  $markOutput = ((& ssh @sshArguments '/usr/sbin/network-role-recovery-probe mark-applied /etc/elysium-test/network-recovery 100' 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0 -or ($markOutput | ConvertFrom-Json).state -ne 'AwaitingConfirmation') {
    throw "Could not persist the awaiting-confirmation state: $markOutput"
  }

  $rollbackBootId = Restart-Guest -Phase 'unconfirmed candidate restart' -PreviousBootId $initialBootId
  $rollbackHash = ((& ssh @sshArguments "sha256sum /etc/config/network | cut -d' ' -f1" 2>$null) -join '').Trim()
  Copy-FromGuest -RemotePath '/etc/elysium-test/network-recovery/boot-recovery-result.json' -LocalPath $rollbackBootPath
  $rollbackResult = Get-Content -LiteralPath $rollbackBootPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($rollbackHash -ne $originalHash -or $rollbackResult.action -ne 'recover-restored' -or $rollbackResult.state -ne 'RolledBack') {
    throw 'Early boot recovery did not restore the exact last confirmed network configuration.'
  }

  $retryBootId = Restart-Guest -Phase 'completed rollback restart' -PreviousBootId $rollbackBootId
  $retryHash = ((& ssh @sshArguments "sha256sum /etc/config/network | cut -d' ' -f1" 2>$null) -join '').Trim()
  Copy-FromGuest -RemotePath '/etc/elysium-test/network-recovery/boot-recovery-result.json' -LocalPath $retryBootPath
  $retryResult = Get-Content -LiteralPath $retryBootPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($retryHash -ne $originalHash -or $retryResult.action -ne 'recover-terminal' -or $retryResult.state -ne 'RolledBack') {
    throw 'Completed rollback was not stable across the next restart.'
  }

  $prepareCommittedOutput = ((& ssh @sshArguments "/usr/sbin/network-role-recovery-probe prepare /etc/elysium-test/network-recovery /etc/config/network '$candidateHash' restart-commit-2 60" 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0 -or ($prepareCommittedOutput | ConvertFrom-Json).state -ne 'Prepared') {
    throw "Could not prepare the confirmed-path transaction: $prepareCommittedOutput"
  }
  & ssh @sshArguments 'cp /etc/elysium-test/network-recovery/candidate.test-only /etc/config/network' 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not apply the persistent candidate for the confirmed-path transaction.'
  }
  $markCommittedOutput = ((& ssh @sshArguments '/usr/sbin/network-role-recovery-probe mark-applied /etc/elysium-test/network-recovery 200' 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0 -or ($markCommittedOutput | ConvertFrom-Json).state -ne 'AwaitingConfirmation') {
    throw "Could not persist the confirmed-path awaiting state: $markCommittedOutput"
  }
  $confirmOutput = ((& ssh @sshArguments '/usr/sbin/network-role-recovery-probe confirm /etc/elysium-test/network-recovery 220' 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0 -or ($confirmOutput | ConvertFrom-Json).state -ne 'Committed') {
    throw "Could not commit the confirmed-path transaction: $confirmOutput"
  }

  $committedBootId = Restart-Guest -Phase 'confirmed candidate restart' -PreviousBootId $retryBootId
  $committedHash = ((& ssh @sshArguments "sha256sum /etc/config/network | cut -d' ' -f1" 2>$null) -join '').Trim()
  Copy-FromGuest -RemotePath '/etc/elysium-test/network-recovery/boot-recovery-result.json' -LocalPath $committedBootPath
  $committedResult = Get-Content -LiteralPath $committedBootPath -Raw -Encoding UTF8 | ConvertFrom-Json
  if ($committedHash -ne $candidateHash -or $committedResult.action -ne 'recover-terminal' -or $committedResult.state -ne 'Committed') {
    throw 'A confirmed candidate was incorrectly rolled back during restart.'
  }
} catch {
  $runError = $_.Exception.Message
} finally {
  if ($process -and -not $process.HasExited) {
    Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
    Wait-Process -Id $process.Id -Timeout 5 -ErrorAction SilentlyContinue
  }
}

$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$baseImageUnmodified = $baseImageHashAfter -eq $baseImageHashBefore
if (-not $baseImageUnmodified -and -not $runError) {
  $runError = 'The OpenWrt base image changed during restart recovery validation.'
}
$result = [ordered]@{
  validation = 'NET-TXN-RECOVERY-QEMU-001'
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  portCount = $PortCount
  selectedWan = $SelectedWan
  startOrder = [ordered]@{ recovery = $recoveryStart; network = $networkStart; recoveryRunsFirst = $recoveryStart -and $networkStart -and [int]$recoveryStart -lt [int]$networkStart }
  bootIds = [ordered]@{ initial = $initialBootId; rollback = $rollbackBootId; stableRollback = $retryBootId; committed = $committedBootId }
  hashes = [ordered]@{ original = $originalHash; candidate = $candidateHash; rollback = $rollbackHash; stableRollback = $retryHash; committed = $committedHash }
  unconfirmedRestartRestoredPrevious = $rollbackHash -and $rollbackHash -eq $originalHash
  completedRollbackStable = $retryHash -and $retryHash -eq $originalHash
  confirmedRestartKeptCandidate = $committedHash -and $committedHash -eq $candidateHash
  recoveryProbeSha256 = $recoveryProbeHash
  networkPlanProbeSha256 = $planProbeHash
  temporarySnapshot = $true
  networksRestricted = $true
  managementBindAddress = '127.0.0.1'
  baseImageHashBefore = $baseImageHashBefore
  baseImageHashAfter = $baseImageHashAfter
  baseImageUnmodified = $baseImageUnmodified
  evidence = [ordered]@{ plan = $planPath; rollbackBoot = $rollbackBootPath; retryBoot = $retryBootPath; committedBoot = $committedBootPath; serialLog = $serialLogPath; qemuErrorLog = $qemuErrorPath }
  error = $runError
}
[System.IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
if ($runError) {
  throw "$runError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $result.validation
  UnconfirmedRestartRollback = 'PASS'
  RollbackStableAfterSecondRestart = 'PASS'
  ConfirmedRestartPersistence = 'PASS'
  RecoveryStartsBeforeNetwork = 'PASS'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
