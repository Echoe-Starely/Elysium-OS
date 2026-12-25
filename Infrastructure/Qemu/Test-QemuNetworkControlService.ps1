[CmdletBinding()]
param(
  [string]$ProductFixtureManifestPath,
  [string]$ImagePath,
  [string]$RuntimePath,
  [ValidateRange(30, 300)]
  [int]$TimeoutSeconds = 90,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$topologyPath = Join-Path $PSScriptRoot 'product-network-topology.json'
if (-not $ProductFixtureManifestPath) {
  $ProductFixtureManifestPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-product-fixture\elysiumd-0.1.0-r1005.json'
}
$manifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProductFixtureManifestPath)
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$packagePath = Join-Path (Split-Path -Parent $manifestPath) $manifest.package.filename
if (-not (Test-Path -LiteralPath $packagePath -PathType Leaf)) { throw "Test package not found: $packagePath" }
$packageHash = (Get-FileHash -LiteralPath $packagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($packageHash -ne $manifest.package.sha256) { throw 'Test package checksum does not match its manifest.' }

$baseline = Get-Content -LiteralPath $baselinePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $baselinePath) $baseline.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)
if (-not $ImagePath) {
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$($artifact.filename -replace '\.gz$', '')"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)
& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $baselinePath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
& (Join-Path $PSScriptRoot 'Test-QemuProductTopology.ps1') -ConfigurationPath $topologyPath | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if (-not $runtime -or -not $runtime.Firmware) { throw 'QEMU and x86-64 UEFI firmware are required.' }

$topologyParameters = @{ PortCount = 3; ConfigurationPath = $topologyPath; EnableLocalManagement = $true }
if ($ManagementHostPort) { $topologyParameters.ManagementHostPort = $ManagementHostPort }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') @topologyParameters
$managementNetwork = @($topology.Networks | Where-Object HasManagementForwarding)
if ($managementNetwork.Count -ne 1) { throw 'Expected exactly one loopback management forwarding.' }
$portMatch = [regex]::Match($managementNetwork[0].NetdevArgument, 'hostfwd=tcp:127\.0\.0\.1:(\d+)-')
if (-not $portMatch.Success) { throw 'Management forwarding is not loopback-only.' }
$managementPort = [int]$portMatch.Groups[1].Value

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$prefix = "network-control-qemu-$timestamp"
$serialLogPath = Join-Path $evidenceDirectory "$prefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$prefix-qemu-error.log"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$requestPath = Join-Path $evidenceDirectory "$prefix-request.json"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"

$arguments = [Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-Network-Control-Service',
  '-machine', $baseline.machine,
  '-m', [string]$baseline.memoryMiB,
  '-smp', [string]$baseline.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
  '-drive', "file=$resolvedImagePath,format=$($baseline.disk.format),if=$($baseline.disk.interface),snapshot=on",
  '-display', 'none', '-monitor', 'none', '-serial', "file:$serialLogPath"
)) { $arguments.Add($argument) }
foreach ($argument in @($topology.QemuArguments)) { $arguments.Add([string]$argument) }

$sshArguments = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$knownHostsPath",'-o','LogLevel=ERROR','-o','ConnectTimeout=2','-p',[string]$managementPort,'root@127.0.0.1')
$scpArguments = @('-O','-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$knownHostsPath",'-o','LogLevel=ERROR','-o','ConnectTimeout=5','-P',[string]$managementPort)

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

function Get-GuestHash {
  param([Parameter(Mandatory)][string]$Path)
  $hash = Invoke-Guest -Command "sha256sum '$Path' | cut -d' ' -f1"
  if ($hash -notmatch '^[0-9a-f]{64}$') { throw "Invalid guest hash for $Path." }
  return $hash
}

function Invoke-Control {
  param([Parameter(Mandatory)]$Request, [Parameter(Mandatory)][string]$Label)
  $json = $Request | ConvertTo-Json -Depth 8 -Compress
  [IO.File]::WriteAllText($requestPath, $json, [Text.UTF8Encoding]::new($false))
  & scp @scpArguments $requestPath 'root@127.0.0.1:/tmp/elysium-network-request.json' 2>$null
  if ($LASTEXITCODE -ne 0) { throw "Could not upload $Label request." }
  $responseText = Invoke-Guest -Command '/usr/sbin/elysium-networkd --request "$(cat /tmp/elysium-network-request.json)"'
  $responsePath = Join-Path $evidenceDirectory "$prefix-$Label.json"
  [IO.File]::WriteAllText($responsePath, $responseText, [Text.UTF8Encoding]::new($false))
  return $responseText | ConvertFrom-Json -ErrorAction Stop
}

function New-RoleRequest {
  param([Parameter(Mandatory)]$Inventory, [Parameter(Mandatory)][string]$Wan, [Parameter(Mandatory)][string]$TransactionId, [int]$Window = 10)
  $roles = @($Inventory.ports | ForEach-Object {
    [ordered]@{ stableHardwareId = $_.hardwareId; role = if ($_.kernelName -eq $Wan) { 'WAN' } else { 'LAN' } }
  })
  return [ordered]@{ operation = 'apply'; transactionId = $TransactionId; confirmationWindowSeconds = $Window; roles = $roles }
}

function Wait-ForTransactionState {
  param([string]$State, [int]$Seconds = 20)
  $deadline = (Get-Date).AddSeconds($Seconds)
  do {
    $response = Invoke-Control -Request ([ordered]@{ operation = 'status' }) -Label 'status-poll'
    if ($response.ok -and $response.transaction.state -eq $State) { return $response }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "Transaction did not reach $State within $Seconds seconds."
}

$process = $null
$runError = $null
$baseHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$facts = [ordered]@{}
try {
  $startArguments = $arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh
  $facts.bootIdBefore = Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id'

  $guestPackage = "/tmp/$($manifest.package.filename)"
  & scp @scpArguments $packagePath "root@127.0.0.1:$guestPackage" 2>$null
  if ($LASTEXITCODE -ne 0 -or (Get-GuestHash -Path $guestPackage) -ne $packageHash) { throw 'Package transfer or checksum validation failed.' }
  $null = Invoke-Guest -Command "apk add --allow-untrusted '$guestPackage'"
  $null = Invoke-Guest -Command "rm -f '$guestPackage'"
  $facts.defaultControlEnabled = Invoke-Guest -Command "uci -q get elysiumd.main.network_control_enabled"
  $facts.defaultSocketAbsent = (Invoke-Guest -Command "test ! -e /var/run/elysium/network-control.sock && echo yes") -eq 'yes'
  if ($facts.defaultControlEnabled -ne '0' -or -not $facts.defaultSocketAbsent) { throw 'Network control was not disabled by default.' }

  $null = Invoke-Guest -Command "uci set elysiumd.main.enabled='1'; uci set elysiumd.main.network_control_enabled='1'; uci commit elysiumd; /etc/init.d/elysiumd restart; /etc/init.d/elysium-networkd restart"
  Start-Sleep -Seconds 1
  $facts.socket = Invoke-Guest -Command "ls -ld /var/run/elysium/network-control.sock"
  $facts.socketParent = Invoke-Guest -Command "ls -ld /var/run/elysium"
  if ($facts.socket -notmatch '^srw-------\s+\d+\s+root\s+root\s+' -or $facts.socketParent -notmatch '^drwx------\s+\d+\s+root\s+root\s+') { throw "Unexpected socket permissions: $($facts.socket), parent $($facts.socketParent)" }

  $inventoryText = Invoke-Guest -Command 'wget -qO- http://127.0.0.1:9080/api/v1/network/ports'
  $inventory = $inventoryText | ConvertFrom-Json -ErrorAction Stop
  if (@($inventory.ports).Count -ne 3) { throw 'Expected a three-port inventory.' }
  $originalHash = Get-GuestHash -Path '/etc/config/network'

  $invalid = Invoke-Control -Request ([ordered]@{ operation = 'shell'; command = 'reboot' }) -Label 'invalid-command'
  if ($invalid.ok -or $invalid.error.code -ne 'invalidRequest') { throw 'Arbitrary command-shaped input was not rejected.' }
  $postResponse = Invoke-Guest -Command "printf 'POST /api/v1/network/roles HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' | nc 127.0.0.1 9080; true"
  if ($postResponse -notmatch '^HTTP/1\.1 405') { throw "Public HTTP mutation did not return 405: $postResponse" }

  $applyConfirmed = Invoke-Control -Request (New-RoleRequest -Inventory $inventory -Wan 'eth2' -TransactionId 'service-confirm-1' -Window 30) -Label 'apply-confirmed'
  if (-not $applyConfirmed.ok -or $applyConfirmed.transaction.state -ne 'AwaitingConfirmation') { throw 'Confirmed candidate did not enter its confirmation window.' }
  $confirmedHash = Get-GuestHash -Path '/etc/config/network'
  if ($confirmedHash -eq $originalHash) { throw 'Confirmed candidate did not change network role membership.' }
  $confirmed = Invoke-Control -Request ([ordered]@{ operation = 'confirm'; transactionId = 'service-confirm-1' }) -Label 'confirm'
  if (-not $confirmed.ok -or $confirmed.transaction.state -ne 'Committed') { throw 'Candidate was not committed by explicit confirmation.' }
  $facts.roleRevisionAfterConfirm = [int](Invoke-Guest -Command "ls /etc/elysium/network-role-state.d/role-plan-*.json | wc -l")
  if ($facts.roleRevisionAfterConfirm -ne 1 -or (Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') { throw 'Confirmed role plan was not published exactly once.' }

  $timeoutApply = Invoke-Control -Request (New-RoleRequest -Inventory $inventory -Wan 'eth1' -TransactionId 'service-timeout-2') -Label 'apply-timeout'
  if (-not $timeoutApply.ok -or $timeoutApply.transaction.state -ne 'AwaitingConfirmation') { throw 'Timeout candidate did not enter its confirmation window.' }
  $timedOut = Wait-ForTransactionState -State 'RolledBack' -Seconds 20
  if ((Get-GuestHash -Path '/etc/config/network') -ne $confirmedHash) { throw 'Timeout did not restore the last confirmed configuration.' }
  if ([int](Invoke-Guest -Command "ls /etc/elysium/network-role-state.d/role-plan-*.json | wc -l") -ne 1) { throw 'Timed-out role plan was incorrectly published.' }

  $restartApply = Invoke-Control -Request (New-RoleRequest -Inventory $inventory -Wan 'eth1' -TransactionId 'service-restart-3' -Window 60) -Label 'apply-restart'
  if (-not $restartApply.ok -or $restartApply.transaction.state -ne 'AwaitingConfirmation') { throw 'Restart candidate did not enter its confirmation window.' }
  $oldBootId = $facts.bootIdBefore
  & ssh @sshArguments 'reboot' 2>$null
  Start-Sleep -Seconds 3
  Wait-ForSsh
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $newBootId = (Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id')
    if ($newBootId -ne $oldBootId) { break }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  if ($newBootId -eq $oldBootId) { throw 'Guest reboot did not produce a new boot ID.' }
  Start-Sleep -Seconds 2
  $afterRestart = Invoke-Control -Request ([ordered]@{ operation = 'status' }) -Label 'status-after-restart'
  if (-not $afterRestart.ok -or $afterRestart.transaction.state -ne 'RolledBack') { throw 'Early startup recovery did not finish the unconfirmed transaction.' }
  if ((Get-GuestHash -Path '/etc/config/network') -ne $confirmedHash) { throw 'Restart recovery did not restore the last confirmed configuration.' }
  if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') { throw 'Restart recovery did not clear the pending role plan.' }

  $denial = Invoke-Guest -Command "if command -v setpriv >/dev/null; then setpriv --reuid 65534 --regid 65534 --clear-groups /usr/sbin/elysium-networkd --request x >/dev/null 2>&1 && echo allowed || echo denied; else echo mode-only; fi"
  if ($denial -notin @('denied', 'mode-only')) { throw 'An unprivileged socket request unexpectedly succeeded.' }
  $facts.unprivilegedRequest = $denial
  $facts.bootIdAfter = $newBootId
  $facts.originalConfigSha256 = $originalHash
  $facts.confirmedConfigSha256 = $confirmedHash
  $facts.confirmedState = $confirmed.transaction.state
  $facts.timeoutState = $timedOut.transaction.state
  $facts.restartState = $afterRestart.transaction.state
} catch {
  $runError = $_.Exception.Message
} finally {
  if ($process -and -not $process.HasExited) {
    Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
    $null = $process.WaitForExit(10000)
  }
}

$baseHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($baseHashAfter -ne $baseHashBefore -and -not $runError) { $runError = 'The official base image changed during validation.' }
$result = [ordered]@{
  validation = 'NET-CONTROL-QEMU-001'
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  sourceRevision = $manifest.currentSource.revision
  package = [ordered]@{ filename = $manifest.package.filename; sha256 = $packageHash }
  facts = $facts
  publicHttpMutationEnabled = $false
  temporarySnapshot = $true
  networksRestricted = $true
  managementBindAddress = '127.0.0.1'
  baseImageHashBefore = $baseHashBefore
  baseImageHashAfter = $baseHashAfter
  baseImageUnmodified = $baseHashAfter -eq $baseHashBefore
  evidence = [ordered]@{ serialLog = $serialLogPath; qemuErrorLog = $qemuErrorPath }
  error = $runError
}
[IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
if ($runError) { throw "$runError Evidence: $resultPath" }

[pscustomobject]@{
  Validation = $result.validation
  SocketPermissions = 'PASS'
  ExplicitConfirm = 'PASS'
  TimeoutRollback = 'PASS'
  RestartRecovery = 'PASS'
  PublicHttpMutation = 'disabled'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
