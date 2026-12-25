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
  $ProductFixtureManifestPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-product-fixture\elysiumd-0.1.0-r1006.json'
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
$prefix = "network-gateway-qemu-$timestamp"
$serialLogPath = Join-Path $evidenceDirectory "$prefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$prefix-qemu-error.log"
$knownHostsPath = Join-Path $evidenceDirectory "$prefix-known-hosts"
$httpRequestPath = Join-Path $evidenceDirectory "$prefix-http-request.txt"
$resultPath = Join-Path $evidenceDirectory "$prefix-result.json"

$arguments = [Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-Network-Gateway',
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

function Invoke-Http {
  param(
    [Parameter(Mandatory)][ValidateSet('GET','POST')][string]$Method,
    [Parameter(Mandatory)][string]$Path,
    [string]$Body = '',
    [string]$ContentType
  )
  $contentTypeHeader = if ($ContentType) { "Content-Type: $ContentType`r`n" } else { '' }
  $bodyBytes = [Text.Encoding]::UTF8.GetByteCount($Body)
  $rawRequest = "$Method $Path HTTP/1.1`r`nHost: 127.0.0.1`r`n${contentTypeHeader}Content-Length: $bodyBytes`r`nConnection: close`r`n`r`n$Body"
  [IO.File]::WriteAllText($httpRequestPath, $rawRequest, [Text.UTF8Encoding]::new($false))
  & scp @scpArguments $httpRequestPath 'root@127.0.0.1:/tmp/elysium-http-request' 2>$null
  if ($LASTEXITCODE -ne 0) { throw "Could not upload HTTP request for $Path." }
  $responseText = Invoke-Guest -Command 'nc 127.0.0.1 9080 < /tmp/elysium-http-request'
  $statusMatch = [regex]::Match($responseText, '^HTTP/1\.1\s+(\d{3})')
  if (-not $statusMatch.Success) { throw "Invalid HTTP response for $Path`: $responseText" }
  $parts = [regex]::Split($responseText, "\r?\n\r?\n", 2)
  if ($parts.Count -ne 2) { throw "HTTP response has no body for $Path." }
  $parsedBody = $parts[1] | ConvertFrom-Json -ErrorAction Stop
  return [pscustomobject]@{ Status = [int]$statusMatch.Groups[1].Value; Body = $parsedBody; Raw = $responseText }
}

function New-Roles {
  param([Parameter(Mandatory)]$Inventory, [Parameter(Mandatory)][string]$Wan)
  return @($Inventory.ports | ForEach-Object {
    [ordered]@{
      stableHardwareId = $_.hardwareId
      role = if ($_.kernelName -eq $Wan) { 'WAN' } else { 'LAN' }
    }
  })
}

function Wait-ForBusinessState {
  param([Parameter(Mandatory)][string]$State, [int]$Seconds = 80)
  $deadline = (Get-Date).AddSeconds($Seconds)
  do {
    $response = Invoke-Http -Method GET -Path '/api/v1/network/change'
    if ($response.Status -eq 200 -and $response.Body.change.state -eq $State) { return $response }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "Business change did not reach $State within $Seconds seconds."
}

function Wait-ForUndoWindowEnd {
  param([int]$Seconds = 70)
  $deadline = (Get-Date).AddSeconds($Seconds)
  do {
    $response = Invoke-Http -Method GET -Path '/api/v1/network/change'
    if ($response.Status -eq 200 -and $response.Body.change.state -eq 'stabilizing' -and [int]$response.Body.change.secondsRemaining -eq 0) { return $response }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "Undo window did not end within $Seconds seconds."
}

$process = $null
$runError = $null
$baseHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$facts = [ordered]@{}
try {
  $startArguments = $arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh

  $guestPackage = "/tmp/$($manifest.package.filename)"
  & scp @scpArguments $packagePath "root@127.0.0.1:$guestPackage" 2>$null
  if ($LASTEXITCODE -ne 0 -or (Get-GuestHash -Path $guestPackage) -ne $packageHash) { throw 'Package transfer or checksum validation failed.' }
  $null = Invoke-Guest -Command "apk add --allow-untrusted '$guestPackage'"
  $null = Invoke-Guest -Command "rm -f '$guestPackage'"

  $facts.defaultServiceEnabled = Invoke-Guest -Command "uci -q get elysiumd.main.enabled"
  $facts.defaultControlEnabled = Invoke-Guest -Command "uci -q get elysiumd.main.network_control_enabled"
  $facts.defaultGatewayEnabled = Invoke-Guest -Command "uci -q get elysiumd.main.network_gateway_enabled"
  $facts.defaultSocketAbsent = (Invoke-Guest -Command "test ! -e /var/run/elysium/network-control.sock && echo yes") -eq 'yes'
  if ($facts.defaultServiceEnabled -ne '0' -or $facts.defaultControlEnabled -ne '0' -or $facts.defaultGatewayEnabled -ne '0' -or -not $facts.defaultSocketAbsent) {
    throw 'The service, control path, or business gateway was not disabled by default.'
  }

  $null = Invoke-Guest -Command "uci set elysiumd.main.enabled='1'; uci set elysiumd.main.network_control_enabled='1'; uci set elysiumd.main.network_gateway_enabled='1'; uci commit elysiumd; /etc/init.d/elysium-networkd restart; /etc/init.d/elysiumd restart"
  Start-Sleep -Seconds 1
  $health = Invoke-Http -Method GET -Path '/healthz'
  if ($health.Status -ne 200 -or -not $health.Body.networkGatewayEnabled -or $health.Body.readOnly) { throw 'Health response did not report the enabled business gateway.' }

  $inventoryResponse = Invoke-Http -Method GET -Path '/api/v1/network/ports'
  $inventory = $inventoryResponse.Body
  if ($inventoryResponse.Status -ne 200 -or @($inventory.ports).Count -ne 3) { throw 'Expected a three-port inventory.' }
  $originalHash = Get-GuestHash -Path '/etc/config/network'

  $wrongType = Invoke-Http -Method POST -Path '/api/v1/network/change' -Body '{}' -ContentType 'text/plain'
  if ($wrongType.Status -ne 415 -or $wrongType.Body.error -ne 'json_required') { throw 'A non-JSON network write was not rejected.' }
  $unsafeBody = [ordered]@{ roles = New-Roles -Inventory $inventory -Wan 'eth2'; confirmationWindowSeconds = 1; rawConfig = 'do-not-accept' } | ConvertTo-Json -Depth 8 -Compress
  $unsafe = Invoke-Http -Method POST -Path '/api/v1/network/change' -Body $unsafeBody -ContentType 'application/json'
  if ($unsafe.Status -ne 400 -or $unsafe.Body.error -ne 'invalid_request') { throw 'Caller-controlled deadline or raw configuration was not rejected.' }

  $undoBody = [ordered]@{ roles = New-Roles -Inventory $inventory -Wan 'eth2' } | ConvertTo-Json -Depth 8 -Compress
  $undoApply = Invoke-Http -Method POST -Path '/api/v1/network/change' -Body $undoBody -ContentType 'application/json'
  if ($undoApply.Status -ne 200 -or $undoApply.Body.change.state -ne 'stabilizing' -or -not $undoApply.Body.change.canUndo -or [int]$undoApply.Body.change.secondsRemaining -lt 58 -or [int]$undoApply.Body.change.secondsRemaining -gt 60) {
    throw 'The first single-apply request did not open the fixed 60-second undo window.'
  }
  $undoTransactionId = [string]$undoApply.Body.change.transactionId
  if ((Get-GuestHash -Path '/etc/config/network') -eq $originalHash) { throw 'The first candidate did not change the network configuration.' }
  $earlyComplete = Invoke-Http -Method POST -Path "/api/v1/network/change/$undoTransactionId/complete" -Body '{}' -ContentType 'application/json'
  if ($earlyComplete.Status -ne 409 -or $earlyComplete.Body.error -ne 'stabilization_in_progress') { throw 'The gateway allowed completion before the undo window ended.' }
  $undone = Invoke-Http -Method POST -Path "/api/v1/network/change/$undoTransactionId/undo" -Body '{}' -ContentType 'application/json'
  if ($undone.Status -ne 200 -or $undone.Body.change.state -ne 'reverted' -or $undone.Body.change.canUndo) { throw 'Explicit undo did not return a reverted state.' }
  if ((Get-GuestHash -Path '/etc/config/network') -ne $originalHash) { throw 'Explicit undo did not restore the original configuration.' }
  if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') { throw 'Explicit undo did not clear the pending role plan.' }

  $saveApply = Invoke-Http -Method POST -Path '/api/v1/network/change' -Body $undoBody -ContentType 'application/json'
  if ($saveApply.Status -ne 200 -or $saveApply.Body.change.state -ne 'stabilizing') { throw 'The automatic-save candidate was not applied.' }
  $saveTransactionId = [string]$saveApply.Body.change.transactionId
  $null = Wait-ForUndoWindowEnd
  $saved = Invoke-Http -Method POST -Path "/api/v1/network/change/$saveTransactionId/complete" -Body '{}' -ContentType 'application/json'
  if ($saved.Status -ne 200 -or $saved.Body.change.state -ne 'saved' -or $saved.Body.change.canUndo) { throw 'The management client could not complete the change after the undo window.' }
  $savedHash = Get-GuestHash -Path '/etc/config/network'
  $roleRevisionAfterSave = [int](Invoke-Guest -Command "ls /etc/elysium/network-role-state.d/role-plan-*.json | wc -l")
  if ($roleRevisionAfterSave -ne 1 -or (Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') { throw 'Saved roles were not published exactly once.' }
  $savedInventory = (Invoke-Http -Method GET -Path '/api/v1/network/ports').Body
  $savedWan = @($savedInventory.ports | Where-Object currentRole -eq 'WAN')
  if ($savedWan.Count -ne 1 -or $savedWan[0].kernelName -ne 'eth2' -or $savedInventory.roleStateRevision -ne 1) { throw 'Saved roles were not exposed by the public inventory.' }

  $absenceBody = [ordered]@{ roles = New-Roles -Inventory $savedInventory -Wan 'eth1' } | ConvertTo-Json -Depth 8 -Compress
  $absenceApply = Invoke-Http -Method POST -Path '/api/v1/network/change' -Body $absenceBody -ContentType 'application/json'
  if ($absenceApply.Status -ne 200 -or $absenceApply.Body.change.state -ne 'stabilizing') { throw 'The absence-recovery candidate was not applied.' }
  $rolledBack = Wait-ForBusinessState -State 'reverted' -Seconds 75
  if ((Get-GuestHash -Path '/etc/config/network') -ne $savedHash) { throw 'Client absence did not restore the last saved configuration.' }
  if ([int](Invoke-Guest -Command "ls /etc/elysium/network-role-state.d/role-plan-*.json | wc -l") -ne 1) { throw 'The absent client candidate was incorrectly published.' }
  if ((Invoke-Guest -Command 'test ! -e /etc/elysium/network-role-pending.json && echo yes') -ne 'yes') { throw 'Client absence rollback did not clear the pending role plan.' }

  $facts.gatewayHealth = $health.Body
  $facts.originalConfigSha256 = $originalHash
  $facts.savedConfigSha256 = $savedHash
  $facts.undoState = $undone.Body.change.state
  $facts.earlyCompleteStatus = $earlyComplete.Status
  $facts.saveState = $saved.Body.change.state
  $facts.roleRevisionAfterSave = $roleRevisionAfterSave
  $facts.absenceState = $rolledBack.Body.change.state
  $facts.finalWan = $savedWan[0].kernelName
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
  validation = 'NET-GATEWAY-QEMU-001'
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  sourceRevision = $manifest.currentSource.revision
  package = [ordered]@{ filename = $manifest.package.filename; sha256 = $packageHash }
  facts = $facts
  testOnly = $true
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
  DefaultOff = 'PASS'
  RequestBoundary = 'PASS'
  ExplicitUndo = 'PASS'
  AutomaticSave = 'PASS'
  ClientAbsenceRollback = 'PASS'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
