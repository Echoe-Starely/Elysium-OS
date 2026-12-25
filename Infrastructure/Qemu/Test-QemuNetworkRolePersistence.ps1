[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidateRange(1, 10)]
  [int]$PortCount,
  [string]$BaselineConfigurationPath,
  [string]$TopologyConfigurationPath,
  [string]$ProbePath,
  [switch]$ValidateProductInventory,
  [string]$ProductFixtureManifestPath,
  [switch]$ValidateUciRollback,
  [string]$NetworkPlanProbePath,
  [ValidatePattern('^eth[0-9]+$')]
  [string]$SelectedWan,
  [string]$ImagePath,
  [string]$RuntimePath,
  [ValidateRange(10, 300)]
  [int]$TimeoutSeconds = 90,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
if (-not $BaselineConfigurationPath) {
  $BaselineConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
if (-not $TopologyConfigurationPath) {
  $TopologyConfigurationPath = Join-Path $PSScriptRoot 'product-network-topology.json'
}
if (-not $ProbePath) {
  $ProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\network-role-store-probe'
}

$resolvedBaselinePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BaselineConfigurationPath)
$resolvedTopologyPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TopologyConfigurationPath)
$resolvedProbePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProbePath)
$probeChecksumPath = "$resolvedProbePath.sha256"
$baseline = Get-Content -LiteralPath $resolvedBaselinePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedBaselinePath) $baseline.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)

& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $resolvedBaselinePath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
& (Join-Path $PSScriptRoot 'Test-QemuProductTopology.ps1') -ConfigurationPath $resolvedTopologyPath | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if (-not $runtime -or -not $runtime.Firmware) {
  throw 'QEMU and its x86-64 UEFI firmware are required.'
}
if (-not (Test-Path -LiteralPath $resolvedProbePath -PathType Leaf) -or -not (Test-Path -LiteralPath $probeChecksumPath -PathType Leaf)) {
  throw 'The cross-compiled network role store probe or checksum is missing.'
}
$probeHash = (Get-FileHash -LiteralPath $resolvedProbePath -Algorithm SHA256).Hash.ToLowerInvariant()
$expectedChecksumLine = "$probeHash  network-role-store-probe"
if ((Get-Content -LiteralPath $probeChecksumPath -Raw -Encoding ASCII).Trim() -ne $expectedChecksumLine) {
  throw 'The network role store probe checksum does not match the binary.'
}

$resolvedNetworkPlanProbePath = $null
$networkPlanProbeHash = $null
if ($ValidateUciRollback) {
  if (-not $NetworkPlanProbePath) {
    $NetworkPlanProbePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes\openwrt-network-plan-probe'
  }
  $resolvedNetworkPlanProbePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NetworkPlanProbePath)
  $networkPlanChecksumPath = "$resolvedNetworkPlanProbePath.sha256"
  if (-not (Test-Path -LiteralPath $resolvedNetworkPlanProbePath -PathType Leaf) -or -not (Test-Path -LiteralPath $networkPlanChecksumPath -PathType Leaf)) {
    throw 'The OpenWrt network plan probe or checksum is missing.'
  }
  $networkPlanProbeHash = (Get-FileHash -LiteralPath $resolvedNetworkPlanProbePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ((Get-Content -LiteralPath $networkPlanChecksumPath -Raw -Encoding ASCII).Trim() -ne "$networkPlanProbeHash  openwrt-network-plan-probe") {
    throw 'The OpenWrt network plan probe checksum does not match the binary.'
  }
}

$productFixture = $null
$resolvedProductPackagePath = $null
$productPackageHash = $null
if ($ValidateProductInventory) {
  if (-not $ProductFixtureManifestPath) {
    $ProductFixtureManifestPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-product-fixture\elysiumd-0.1.0-r1002.json'
  }
  $resolvedProductManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProductFixtureManifestPath)
  if (-not (Test-Path -LiteralPath $resolvedProductManifestPath -PathType Leaf)) {
    throw "Product fixture manifest not found: $resolvedProductManifestPath"
  }
  $productFixture = Get-Content -LiteralPath $resolvedProductManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
  $productFixtureIsValid =
    $productFixture.schemaVersion -eq 1 -and
    $productFixture.testOnly -eq $true -and
    $productFixture.purpose -eq 'NET-PRODUCT-001..010 current-source isolated QEMU fixture' -and
    $productFixture.package.name -eq 'elysiumd' -and
    $productFixture.package.architecture -eq 'x86_64'
  if (-not $productFixtureIsValid) {
    throw 'The product fixture manifest does not describe the current-source isolated QEMU package.'
  }
  $resolvedProductPackagePath = Join-Path (Split-Path -Parent $resolvedProductManifestPath) $productFixture.package.filename
  if (-not (Test-Path -LiteralPath $resolvedProductPackagePath -PathType Leaf)) {
    throw "Product fixture package not found: $resolvedProductPackagePath"
  }
  $productPackage = Get-Item -LiteralPath $resolvedProductPackagePath
  $productPackageHash = (Get-FileHash -LiteralPath $resolvedProductPackagePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($productPackage.Length -ne $productFixture.package.bytes -or $productPackageHash -ne $productFixture.package.sha256) {
    throw 'The product fixture package size or SHA-256 does not match its manifest.'
  }
}

if (-not $ImagePath) {
  $imageFilename = $artifact.filename -replace '\.gz$', ''
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$imageFilename"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)
if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
  throw "Prepared OpenWrt image not found: $resolvedImagePath"
}

$topologyParameters = @{
  PortCount = $PortCount
  ConfigurationPath = $resolvedTopologyPath
  EnableLocalManagement = $true
}
if ($ManagementHostPort) {
  $topologyParameters.ManagementHostPort = $ManagementHostPort
}
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') @topologyParameters
$managementNetwork = @($topology.Networks | Where-Object HasManagementForwarding)
if ($managementNetwork.Count -ne 1) {
  throw 'Product topology did not create exactly one explicit management forwarding.'
}
$managementPortMatch = [regex]::Match($managementNetwork[0].NetdevArgument, 'hostfwd=tcp:127\.0\.0\.1:(\d+)-')
if (-not $managementPortMatch.Success) {
  throw 'Product topology management forwarding is not bound to a loopback TCP port.'
}
$resolvedManagementHostPort = [int]$managementPortMatch.Groups[1].Value

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidenceFamily = if ($ValidateUciRollback) { 'net-role-rollback-qemu' } elseif ($ValidateProductInventory) { 'net-role-api-qemu' } else { 'net-role-persist' }
$evidencePrefix = "$evidenceFamily-$('{0:d2}' -f $PortCount)-$timestamp"
$serialLogPath = Join-Path $evidenceDirectory "$evidencePrefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$evidencePrefix-qemu-error.log"
$knownHostsPath = Join-Path $evidenceDirectory "$evidencePrefix-known-hosts"
$copyLogPath = Join-Path $evidenceDirectory "$evidencePrefix-scp.txt"
$savePath = Join-Path $evidenceDirectory "$evidencePrefix-save.json"
$processReloadPath = Join-Path $evidenceDirectory "$evidencePrefix-process-reload.json"
$rebootReloadPath = Join-Path $evidenceDirectory "$evidencePrefix-reboot-reload.json"
$defaultInventoryPath = Join-Path $evidenceDirectory "$evidencePrefix-default-inventory.json"
$savedInventoryPath = Join-Path $evidenceDirectory "$evidencePrefix-saved-inventory.json"
$rebootInventoryPath = Join-Path $evidenceDirectory "$evidencePrefix-reboot-inventory.json"
$defaultContractPath = Join-Path $evidenceDirectory "$evidencePrefix-default-contract.json"
$savedContractPath = Join-Path $evidenceDirectory "$evidencePrefix-saved-contract.json"
$rebootContractPath = Join-Path $evidenceDirectory "$evidencePrefix-reboot-contract.json"
$installLogPath = Join-Path $evidenceDirectory "$evidencePrefix-install.txt"
$networkPlanPath = Join-Path $evidenceDirectory "$evidencePrefix-network-plan.json"
$networkBatchPath = Join-Path $evidenceDirectory "$evidencePrefix-network.batch"
$networkBeforePath = Join-Path $evidenceDirectory "$evidencePrefix-network-before.uci"
$networkCandidatePath = Join-Path $evidenceDirectory "$evidencePrefix-network-candidate.uci"
$networkRollbackPath = Join-Path $evidenceDirectory "$evidencePrefix-network-rollback.uci"
$resultPath = Join-Path $evidenceDirectory "$evidencePrefix-result.json"
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', "Elysium-Network-Role-Persistence-$PortCount-Port",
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
  '-p', [string]$resolvedManagementHostPort,
  'root@127.0.0.1'
)
$guestProbePath = '/tmp/network-role-store-probe'
$stateDirectory = if ($ValidateProductInventory) { '/etc/elysium/network-role-state.d' } else { '/etc/elysium-test/network-role-state.d' }
if (-not $SelectedWan) {
  $SelectedWan = "eth$($PortCount - 1)"
}
$selectedWanIndex = [int]$SelectedWan.Substring(3)
if ($selectedWanIndex -ge $PortCount) {
  throw "Selected WAN '$SelectedWan' is outside the $PortCount-port topology."
}
$selectedWan = $SelectedWan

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

function Copy-Probe {
  $scpArguments = @(
    '-O',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=no',
    '-o', "UserKnownHostsFile=$knownHostsPath",
    '-o', 'LogLevel=ERROR',
    '-o', 'ConnectTimeout=5',
    '-P', [string]$resolvedManagementHostPort,
    $resolvedProbePath,
    "root@127.0.0.1:$guestProbePath"
  )
  $copyOutput = (& scp @scpArguments 2>&1) -join "`n"
  [System.IO.File]::AppendAllText($copyLogPath, "$copyOutput`n", [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'Failed to copy the role store probe into the QEMU temporary filesystem.'
  }
  $remoteHash = ((& ssh @sshArguments "sha256sum $guestProbePath | cut -d' ' -f1" 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $remoteHash -ne $probeHash) {
    throw "Guest role store probe SHA-256 mismatch. Expected $probeHash, received '$remoteHash'."
  }
  & ssh @sshArguments "chmod 700 $guestProbePath" 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'Unable to make the role store probe executable.'
  }
}

function Wait-ForService {
  param([string]$Phase)

  $deadline = (Get-Date).AddSeconds(20)
  do {
    & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
    if ($LASTEXITCODE -eq 0) {
      return
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)
  throw "The packaged product fixture did not become healthy during $Phase."
}

function Install-ProductFixture {
  $guestPackagePath = "/tmp/$($productFixture.package.filename)"
  $scpArguments = @(
    '-O',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=no',
    '-o', "UserKnownHostsFile=$knownHostsPath",
    '-o', 'LogLevel=ERROR',
    '-o', 'ConnectTimeout=5',
    '-P', [string]$resolvedManagementHostPort,
    $resolvedProductPackagePath,
    "root@127.0.0.1:$guestPackagePath"
  )
  $copyOutput = (& scp @scpArguments 2>&1) -join "`n"
  [System.IO.File]::AppendAllText($copyLogPath, "$copyOutput`n", [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'Failed to copy the product fixture into the QEMU temporary filesystem.'
  }
  $remoteHash = ((& ssh @sshArguments "sha256sum $guestPackagePath | cut -d' ' -f1" 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $remoteHash -ne $productPackageHash) {
    throw "Guest product fixture SHA-256 mismatch. Expected $productPackageHash, received '$remoteHash'."
  }
  $installOutput = (& ssh @sshArguments "apk add --allow-untrusted $guestPackagePath" 2>&1) -join "`n"
  [System.IO.File]::WriteAllText($installLogPath, $installOutput, [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'Product fixture installation failed inside the isolated QEMU snapshot.'
  }
  & ssh @sshArguments "rm -f $guestPackagePath; uci set elysiumd.main.enabled='1'; uci commit elysiumd; /etc/init.d/elysiumd restart" 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw 'The product fixture could not be enabled and started through its packaged service.'
  }
  Wait-ForService -Phase 'initial service start'
  $listenFact = ((& ssh @sshArguments 'awk ''$4 == "0A" && $2 ~ /:2378$/ { print $2 }'' /proc/net/tcp /proc/net/tcp6' 2>$null) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0 -or $listenFact -ne '0100007F:2378') {
    throw "The product fixture did not keep its only listener on 127.0.0.1:9080. Observed '$listenFact'."
  }
}

function Save-And-ValidateInventory {
  param(
    [string]$Label,
    [string]$LocalInventoryPath,
    [string]$LocalContractPath,
    [string]$ExpectedWan
  )

  $guestInventoryPath = "/tmp/elysiumd-network-ports-$Label.json"
  & ssh @sshArguments "wget -q -T 5 -O $guestInventoryPath http://127.0.0.1:9080/api/v1/network/ports" 2>$null
  if ($LASTEXITCODE -ne 0) {
    throw "The product fixture did not return the network port inventory during $Label."
  }
  $inventoryScpArguments = @(
    '-O',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=no',
    '-o', "UserKnownHostsFile=$knownHostsPath",
    '-o', 'LogLevel=ERROR',
    '-o', 'ConnectTimeout=5',
    '-P', [string]$resolvedManagementHostPort,
    "root@127.0.0.1:$guestInventoryPath",
    $LocalInventoryPath
  )
  $inventoryTransferOutput = (& scp @inventoryScpArguments 2>&1) -join "`n"
  [System.IO.File]::AppendAllText($copyLogPath, "$inventoryTransferOutput`n", [System.Text.UTF8Encoding]::new($false))
  & ssh @sshArguments "rm -f $guestInventoryPath" 2>$null
  if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $LocalInventoryPath -PathType Leaf)) {
    throw "The network port inventory could not be copied from the QEMU guest during $Label."
  }
  $contractValidator = Join-Path $projectRoot 'tests\Validate-NetworkPortInventory.mjs'
  $validatorArguments = @($contractValidator, $LocalInventoryPath, [string]$PortCount)
  if ($ExpectedWan) {
    $validatorArguments += $ExpectedWan
  }
  $contractOutput = (& node @validatorArguments 2>&1) -join "`n"
  [System.IO.File]::WriteAllText($LocalContractPath, $contractOutput, [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw "The QEMU network inventory failed the frontend contract during $Label. See $LocalContractPath"
  }
  return $contractOutput | ConvertFrom-Json -ErrorAction Stop
}

$process = $null
$runError = $null
$initialBootId = $null
$rebootBootId = $null
$uciHashBefore = $null
$uciHashAfter = $null
$saved = $null
$processReloaded = $null
$rebootReloaded = $null
$defaultContract = $null
$savedContract = $null
$rebootContract = $null
$bridgeSection = $null
$networkConfigHashBefore = $null
$networkConfigHashCandidate = $null
$networkConfigHashRollback = $null
$onlyRoleMembershipChanged = $false
try {
  $startArguments = $arguments | ForEach-Object {
    if ($_ -match '[\s"]') {
      '"' + ($_ -replace '"', '\"') + '"'
    } else {
      $_
    }
  }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  Wait-ForSsh -Phase 'initial boot'
  $initialBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
  $uciHashBefore = ((& ssh @sshArguments 'uci -q show network | sha256sum | cut -d" " -f1' 2>$null) -join '').Trim()
  if (-not $initialBootId -or -not $uciHashBefore) {
    throw 'Unable to capture the initial boot identifier or network configuration hash.'
  }

  if ($ValidateUciRollback) {
    & ssh @sshArguments 'cp /etc/config/network /tmp/network.before; uci -q show network > /tmp/network.before.uci' 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to preserve the original OpenWrt network configuration.'
    }
    $networkConfigHashBefore = ((& ssh @sshArguments "sha256sum /tmp/network.before | cut -d' ' -f1" 2>$null) -join '').Trim()
  }

  if ($ValidateProductInventory) {
    Install-ProductFixture
    $defaultContract = Save-And-ValidateInventory -Label 'default' -LocalInventoryPath $defaultInventoryPath -LocalContractPath $defaultContractPath
  }

  Copy-Probe
  $saveOutput = (& ssh @sshArguments "ELYSIUMD_SOURCE=openwrt $guestProbePath save $stateDirectory $selectedWan" 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw "Saving the role state failed: $saveOutput"
  }
  [System.IO.File]::WriteAllText($savePath, $saveOutput, [System.Text.UTF8Encoding]::new($false))
  $saved = $saveOutput | ConvertFrom-Json -ErrorAction Stop

  $processReloadOutput = (& ssh @sshArguments "ELYSIUMD_SOURCE=openwrt $guestProbePath load $stateDirectory" 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw "Reloading the role state in a new process failed: $processReloadOutput"
  }
  [System.IO.File]::WriteAllText($processReloadPath, $processReloadOutput, [System.Text.UTF8Encoding]::new($false))
  $processReloaded = $processReloadOutput | ConvertFrom-Json -ErrorAction Stop

  if ($ValidateUciRollback) {
    $guestPlanProbePath = '/tmp/openwrt-network-plan-probe'
    $planProbeScpArguments = @(
      '-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
      '-o', "UserKnownHostsFile=$knownHostsPath", '-o', 'LogLevel=ERROR',
      '-o', 'ConnectTimeout=5', '-P', [string]$resolvedManagementHostPort,
      $resolvedNetworkPlanProbePath, "root@127.0.0.1:$guestPlanProbePath"
    )
    $planCopyOutput = (& scp @planProbeScpArguments 2>&1) -join "`n"
    [System.IO.File]::AppendAllText($copyLogPath, "$planCopyOutput`n", [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'Failed to copy the OpenWrt network plan probe into the QEMU guest.'
    }
    $remotePlanProbeHash = ((& ssh @sshArguments "sha256sum $guestPlanProbePath | cut -d' ' -f1" 2>$null) -join '').Trim()
    if ($remotePlanProbeHash -ne $networkPlanProbeHash) {
      throw 'The guest OpenWrt network plan probe hash does not match.'
    }
    & ssh @sshArguments "chmod 700 $guestPlanProbePath" 2>$null
    $networkUciLines = @(& ssh @sshArguments 'uci -q show network' 2>$null)
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to read the OpenWrt network configuration for bridge discovery.'
    }
    $bridgeSectionMatches = @($networkUciLines | ForEach-Object {
      if ($_ -match "^network\.(.+)\.name='br-lan'$" ) { $Matches[1] }
    })
    if ($bridgeSectionMatches.Count -eq 1) {
      $bridgeSection = $bridgeSectionMatches[0]
    }
    if (-not $bridgeSection -or $bridgeSection -notmatch '^(@device\[[0-9]+\]|[A-Za-z0-9_]+)$') {
      throw "Unable to resolve a safe UCI section for br-lan. Observed '$bridgeSection'."
    }
    $networkPlanOutput = (& ssh @sshArguments "$guestPlanProbePath '$bridgeSection' '$selectedWan'" 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw "The OpenWrt network plan probe failed: $networkPlanOutput"
    }
    [System.IO.File]::WriteAllText($networkPlanPath, $networkPlanOutput, [System.Text.UTF8Encoding]::new($false))
    $networkPlan = $networkPlanOutput | ConvertFrom-Json -ErrorAction Stop
    if ($networkPlan.schemaVersion -ne 1 -or $networkPlan.selectedWan -ne $selectedWan -or @($networkPlan.lanPorts).Count -ne ($PortCount - 1)) {
      throw 'The generated OpenWrt network plan does not match the requested topology.'
    }
    [System.IO.File]::WriteAllText($networkBatchPath, $networkPlan.uciBatch, [System.Text.UTF8Encoding]::new($false))
    $batchScpArguments = @(
      '-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no',
      '-o', "UserKnownHostsFile=$knownHostsPath", '-o', 'LogLevel=ERROR',
      '-o', 'ConnectTimeout=5', '-P', [string]$resolvedManagementHostPort,
      $networkBatchPath, 'root@127.0.0.1:/tmp/network-role.batch'
    )
    $batchCopyOutput = (& scp @batchScpArguments 2>&1) -join "`n"
    [System.IO.File]::AppendAllText($copyLogPath, "$batchCopyOutput`n", [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'Failed to copy the generated UCI batch into the QEMU guest.'
    }
    & ssh @sshArguments 'uci -q batch < /tmp/network-role.batch; uci -q show network > /tmp/network.candidate.uci' 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'Applying the generated UCI batch failed.'
    }
    $networkConfigHashCandidate = ((& ssh @sshArguments "sha256sum /etc/config/network | cut -d' ' -f1" 2>$null) -join '').Trim()
    $uciScpCommon = @('-O', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=no', '-o', "UserKnownHostsFile=$knownHostsPath", '-o', 'LogLevel=ERROR', '-P', [string]$resolvedManagementHostPort)
    & scp @uciScpCommon 'root@127.0.0.1:/tmp/network.before.uci' $networkBeforePath 2>$null
    & scp @uciScpCommon 'root@127.0.0.1:/tmp/network.candidate.uci' $networkCandidatePath 2>$null
    if (-not (Test-Path $networkBeforePath) -or -not (Test-Path $networkCandidatePath)) {
      throw 'Unable to retrieve the before and candidate UCI snapshots.'
    }
    $allowedPrefixes = @("network.$bridgeSection.ports=", 'network.wan.device=', 'network.wan6.device=')
    $beforeStable = @(Get-Content $networkBeforePath | Where-Object { $line=$_; -not @($allowedPrefixes | Where-Object { $line.StartsWith($_) }).Count })
    $candidateStable = @(Get-Content $networkCandidatePath | Where-Object { $line=$_; -not @($allowedPrefixes | Where-Object { $line.StartsWith($_) }).Count })
    $onlyRoleMembershipChanged = -not (Compare-Object $beforeStable $candidateStable -SyncWindow 0)
    if (-not $onlyRoleMembershipChanged -or $networkConfigHashCandidate -eq $networkConfigHashBefore) {
      throw 'The candidate did not exclusively change the allowed role membership fields.'
    }
    & ssh @sshArguments '(sleep 10; cp /tmp/network.before /etc/config/network; /etc/init.d/network reload; echo complete > /tmp/network.rollback.done) >/tmp/network-automatic-rollback.log 2>&1 </dev/null &' 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to arm the guest-local automatic rollback before applying the candidate.'
    }
    & ssh @sshArguments '(/etc/init.d/network reload >/tmp/network-candidate-reload.log 2>&1) &' 2>$null
    Start-Sleep -Seconds 2
    Wait-ForSsh -Phase 'guest-local automatic network rollback'
    $rollbackDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
      & ssh @sshArguments 'test -f /tmp/network.rollback.done' 2>$null
      if ($LASTEXITCODE -eq 0) { break }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $rollbackDeadline)
    if ($LASTEXITCODE -ne 0) {
      throw 'The guest-local automatic rollback did not report completion.'
    }
    $networkConfigHashRollback = ((& ssh @sshArguments "sha256sum /etc/config/network | cut -d' ' -f1" 2>$null) -join '').Trim()
    & ssh @sshArguments 'uci -q show network > /tmp/network.rollback.uci' 2>$null
    & scp @uciScpCommon 'root@127.0.0.1:/tmp/network.rollback.uci' $networkRollbackPath 2>$null
    if ($networkConfigHashRollback -ne $networkConfigHashBefore -or (Compare-Object (Get-Content $networkBeforePath) (Get-Content $networkRollbackPath) -SyncWindow 0)) {
      throw 'Rollback did not restore the original network configuration exactly.'
    }
  }

  if ($ValidateProductInventory) {
    & ssh @sshArguments '/etc/init.d/elysiumd restart' 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'The product service could not be restarted after saving the role state.'
    }
    Wait-ForService -Phase 'saved-role service restart'
    $savedContract = Save-And-ValidateInventory -Label 'saved' -LocalInventoryPath $savedInventoryPath -LocalContractPath $savedContractPath -ExpectedWan $selectedWan
  }

  & ssh @sshArguments 'reboot' 2>$null
  $disconnectDeadline = (Get-Date).AddSeconds(20)
  $disconnected = $false
  do {
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -ne 0) {
      $disconnected = $true
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $disconnectDeadline)
  if (-not $disconnected) {
    throw 'The guest did not disconnect for the role persistence reboot.'
  }
  Wait-ForSsh -Phase 'role persistence reboot'
  $rebootBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
  if (-not $rebootBootId -or $rebootBootId -eq $initialBootId) {
    throw 'The kernel boot identifier did not change after reboot.'
  }
  if ($ValidateProductInventory) {
    Wait-ForService -Phase 'system reboot recovery'
    $rebootContract = Save-And-ValidateInventory -Label 'reboot' -LocalInventoryPath $rebootInventoryPath -LocalContractPath $rebootContractPath -ExpectedWan $selectedWan
  }
  Copy-Probe
  $rebootReloadOutput = (& ssh @sshArguments "ELYSIUMD_SOURCE=openwrt $guestProbePath load $stateDirectory" 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw "Reloading the role state after reboot failed: $rebootReloadOutput"
  }
  [System.IO.File]::WriteAllText($rebootReloadPath, $rebootReloadOutput, [System.Text.UTF8Encoding]::new($false))
  $rebootReloaded = $rebootReloadOutput | ConvertFrom-Json -ErrorAction Stop
  $uciHashAfter = ((& ssh @sshArguments 'uci -q show network | sha256sum | cut -d" " -f1' 2>$null) -join '').Trim()

  foreach ($snapshot in @($saved, $processReloaded, $rebootReloaded)) {
    if ($snapshot.schemaVersion -ne 1 -or $snapshot.revision -ne 1 -or @($snapshot.roles).Count -ne $PortCount) {
      throw 'A saved or reloaded role snapshot has an unexpected schema, revision, or port count.'
    }
    $wanRoles = @($snapshot.roles | Where-Object role -eq 'WAN')
    if ($wanRoles.Count -ne 1 -or $wanRoles[0].kernelName -ne $selectedWan) {
      throw "The custom WAN role did not remain on $selectedWan."
    }
  }
  $savedIdentities = @($saved.roles.stableHardwareId)
  if ((Compare-Object $savedIdentities @($processReloaded.roles.stableHardwareId)) -or
      (Compare-Object $savedIdentities @($rebootReloaded.roles.stableHardwareId))) {
    throw 'Stable hardware identities changed while reloading the saved role state.'
  }
  if (-not $uciHashAfter -or $uciHashAfter -ne $uciHashBefore) {
    throw 'OpenWrt network configuration changed during the role-state-only validation.'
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
  $runError = 'The OpenWrt base image changed during the temporary-snapshot role persistence run.'
}
$validationFamily = if ($ValidateUciRollback) { 'NET-ROLE-ROLLBACK-QEMU' } elseif ($ValidateProductInventory) { 'NET-ROLE-API-QEMU' } else { 'NET-ROLE-PERSIST-QEMU' }
$result = [ordered]@{
  validation = "$validationFamily-$('{0:d3}' -f $PortCount)"
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  portCount = $PortCount
  selectedWan = $selectedWan
  probeSha256 = $probeHash
  networkPlanProbeSha256 = $networkPlanProbeHash
  productFixture = if ($ValidateProductInventory) { [ordered]@{
    filename = $productFixture.package.filename
    version = $productFixture.package.version
    sha256 = $productPackageHash
    sourceRevision = $productFixture.currentSource.revision
  } } else { $null }
  initialBootId = $initialBootId
  rebootBootId = $rebootBootId
  processReload = $processReloaded
  rebootReload = $rebootReloaded
  frontendContract = if ($ValidateProductInventory) { [ordered]@{
    default = $defaultContract
    saved = $savedContract
    reboot = $rebootContract
  } } else { $null }
  uciNetworkHashBefore = $uciHashBefore
  uciNetworkHashAfter = $uciHashAfter
  uciNetworkUnmodified = $uciHashBefore -and $uciHashBefore -eq $uciHashAfter
  uciRollback = if ($ValidateUciRollback) { [ordered]@{
    bridgeSection = $bridgeSection
    originalSha256 = $networkConfigHashBefore
    candidateSha256 = $networkConfigHashCandidate
    rollbackSha256 = $networkConfigHashRollback
    onlyRoleMembershipChanged = $onlyRoleMembershipChanged
    rollbackExact = $networkConfigHashBefore -and $networkConfigHashRollback -eq $networkConfigHashBefore
  } } else { $null }
  temporarySnapshot = $true
  networksRestricted = $true
  managementBindAddress = '127.0.0.1'
  baseImageHashBefore = $baseImageHashBefore
  baseImageHashAfter = $baseImageHashAfter
  baseImageUnmodified = $baseImageUnmodified
  evidence = [ordered]@{
    save = $savePath
    processReload = $processReloadPath
    rebootReload = $rebootReloadPath
    defaultInventory = if ($ValidateProductInventory) { $defaultInventoryPath } else { $null }
    savedInventory = if ($ValidateProductInventory) { $savedInventoryPath } else { $null }
    rebootInventory = if ($ValidateProductInventory) { $rebootInventoryPath } else { $null }
    defaultContract = if ($ValidateProductInventory) { $defaultContractPath } else { $null }
    savedContract = if ($ValidateProductInventory) { $savedContractPath } else { $null }
    rebootContract = if ($ValidateProductInventory) { $rebootContractPath } else { $null }
    installLog = if ($ValidateProductInventory) { $installLogPath } else { $null }
    networkPlan = if ($ValidateUciRollback) { $networkPlanPath } else { $null }
    networkBatch = if ($ValidateUciRollback) { $networkBatchPath } else { $null }
    networkBefore = if ($ValidateUciRollback) { $networkBeforePath } else { $null }
    networkCandidate = if ($ValidateUciRollback) { $networkCandidatePath } else { $null }
    networkRollback = if ($ValidateUciRollback) { $networkRollbackPath } else { $null }
    copyLog = $copyLogPath
    serialLog = $serialLogPath
    qemuErrorLog = $qemuErrorPath
  }
  error = $runError
}
[System.IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
if ($runError) {
  throw "$runError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $result.validation
  Ports = $PortCount
  CustomWan = $selectedWan
  ProcessReload = 'PASS'
  RebootReload = 'PASS'
  FrontendContract = if ($ValidateProductInventory) { 'PASS' } else { 'not-requested' }
  UciRollback = if ($ValidateUciRollback) { 'PASS' } else { 'not-requested' }
  UciNetworkUnmodified = $true
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
