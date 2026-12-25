[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidateRange(1, 10)]
  [int]$PortCount,
  [string]$BaselineConfigurationPath,
  [string]$TopologyConfigurationPath,
  [string]$ImagePath,
  [string]$RuntimePath,
  [switch]$ValidateProductInventory,
  [string]$ProductFixtureManifestPath,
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

$resolvedBaselinePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BaselineConfigurationPath)
$resolvedTopologyPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TopologyConfigurationPath)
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

$productFixture = $null
$resolvedProductPackagePath = $null
$productPackageHash = $null
if ($ValidateProductInventory) {
  if (-not $ProductFixtureManifestPath) {
    $ProductFixtureManifestPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-product-fixture\elysiumd-0.1.0-r1002.json'
  }
  $resolvedProductManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProductFixtureManifestPath)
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

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidenceFamily = if ($ValidateProductInventory) { 'net-inventory-qemu' } else { 'net-enum' }
$evidencePrefix = "$evidenceFamily-$('{0:d2}' -f $PortCount)-$timestamp"
$serialLogPath = Join-Path $evidenceDirectory "$evidencePrefix-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "$evidencePrefix-qemu-error.log"
$probePath = Join-Path $evidenceDirectory "$evidencePrefix-probe.txt"
$knownHostsPath = Join-Path $evidenceDirectory "$evidencePrefix-known-hosts"
$resultPath = Join-Path $evidenceDirectory "$evidencePrefix-result.json"
$copyLogPath = Join-Path $evidenceDirectory "$evidencePrefix-scp.txt"
$installLogPath = Join-Path $evidenceDirectory "$evidencePrefix-install.txt"
$inventoryPath = Join-Path $evidenceDirectory "$evidencePrefix-inventory.json"
$inventoryTransferLogPath = Join-Path $evidenceDirectory "$evidencePrefix-inventory-scp.txt"
$contractLogPath = Join-Path $evidenceDirectory "$evidencePrefix-contract.json"
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', "Elysium-Product-$PortCount-Port-Enumeration",
  '-machine', $baseline.machine,
  '-m', [string]$baseline.memoryMiB,
  '-smp', [string]$baseline.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
  '-drive', "file=$resolvedImagePath,format=$($baseline.disk.format),if=$($baseline.disk.interface),snapshot=on",
  '-display', 'none',
  '-monitor', 'none',
  '-serial', "file:$serialLogPath",
  '-no-reboot'
)) {
  $arguments.Add($argument)
}
foreach ($argument in @($topology.QemuArguments)) {
  $arguments.Add([string]$argument)
}

$process = $null
$probeOutput = ''
$actualPorts = @()
$contractResult = $null
$runError = $null
try {
  $startArguments = $arguments | ForEach-Object {
    if ($_ -match '[\s"]') {
      '"' + ($_ -replace '"', '\"') + '"'
    } else {
      $_
    }
  }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($startArguments -join ' ') -RedirectStandardError $qemuErrorPath -PassThru -WindowStyle Hidden
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  $bootCompleted = $false
  while ((Get-Date) -lt $deadline) {
    if ($process.HasExited) {
      $qemuError = if (Test-Path -LiteralPath $qemuErrorPath) { Get-Content -LiteralPath $qemuErrorPath -Raw -ErrorAction SilentlyContinue } else { '' }
      throw "QEMU exited before OpenWrt completed boot. $qemuError"
    }
    if (Test-Path -LiteralPath $serialLogPath) {
      $serialLog = Get-Content -LiteralPath $serialLogPath -Raw -ErrorAction SilentlyContinue
      if ($serialLog -match 'Please press Enter to activate this console\.') {
        $bootCompleted = $true
        break
      }
    }
    Start-Sleep -Milliseconds 500
  }
  if (-not $bootCompleted) {
    throw "OpenWrt did not complete boot within $TimeoutSeconds seconds."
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
  $probeCommand = '. /etc/openwrt_release; echo RELEASE=$DISTRIB_RELEASE; echo KERNEL=$(uname -r); for path in /sys/class/net/eth[0-9]*; do [ -e "$path" ] || continue; name=${path##*/}; device_path=$(readlink -f "$path/device" 2>/dev/null); driver_path=$(readlink -f "$path/device/driver" 2>/dev/null); driver=${driver_path##*/}; echo "PORT=$name|$driver|$device_path"; done'
  $sshDeadline = (Get-Date).AddSeconds(20)
  do {
    $probeOutput = (& ssh @sshArguments $probeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -eq 0) {
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $sshDeadline)
  if ($LASTEXITCODE -ne 0) {
    throw 'OpenWrt booted, but the loopback-only SSH enumeration probe did not become available.'
  }
  [System.IO.File]::WriteAllText($probePath, $probeOutput, [System.Text.UTF8Encoding]::new($false))

  $portMatches = [regex]::Matches($probeOutput, '(?m)^PORT=(eth\d+)\|([^|]+)\|(.+)$')
  $parsedPorts = foreach ($match in $portMatches) {
    [pscustomobject]@{
      KernelName = $match.Groups[1].Value
      Index = [int]$match.Groups[1].Value.Substring(3)
      Driver = $match.Groups[2].Value
      DevicePath = $match.Groups[3].Value
    }
  }
  $actualPorts = @($parsedPorts | Sort-Object Index)
  $failures = [System.Collections.Generic.List[string]]::new()
  if ($probeOutput -notmatch "(?m)^RELEASE=$([regex]::Escape($profile.buildBaseline.release))$") {
    $failures.Add('OpenWrt release did not match the frozen baseline.')
  }
  if ($probeOutput -notmatch "(?m)^KERNEL=$([regex]::Escape($profile.buildBaseline.kernel))$") {
    $failures.Add('Linux kernel did not match the frozen baseline.')
  }
  if ($actualPorts.Count -ne $PortCount) {
    $failures.Add("Expected $PortCount physical Ethernet ports but found $($actualPorts.Count).")
  }
  for ($index = 0; $index -lt $PortCount; $index++) {
    if ($index -ge $actualPorts.Count -or $actualPorts[$index].KernelName -ne "eth$index") {
      $failures.Add("Expected Linux interface eth$index at product position $index.")
      continue
    }
    if ($actualPorts[$index].Driver -ne 'virtio_net') {
      $failures.Add("Expected virtio_net for eth$index but found '$($actualPorts[$index].Driver)'.")
    }
  }
  if (@($actualPorts.DevicePath | Sort-Object -Unique).Count -ne $actualPorts.Count) {
    $failures.Add('Linux reported duplicate device paths for product ports.')
  }
  if ($failures.Count -gt 0) {
    throw ("QEMU product port enumeration failed:`n- " + ($failures -join "`n- "))
  }

  if ($ValidateProductInventory) {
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
    [System.IO.File]::WriteAllText($copyLogPath, $copyOutput, [System.Text.UTF8Encoding]::new($false))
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
    $healthDeadline = (Get-Date).AddSeconds(20)
    do {
      & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
      if ($LASTEXITCODE -eq 0) {
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $healthDeadline)
    if ($LASTEXITCODE -ne 0) {
      throw 'The packaged product fixture did not become healthy.'
    }
    $listenFact = ((& ssh @sshArguments 'awk ''$4 == "0A" && $2 ~ /:2378$/ { print $2 }'' /proc/net/tcp /proc/net/tcp6' 2>$null) -join "`n").Trim()
    if ($LASTEXITCODE -ne 0 -or $listenFact -ne '0100007F:2378') {
      throw "The product fixture did not keep its only listener on 127.0.0.1:9080. Observed '$listenFact'."
    }
    & ssh @sshArguments 'wget -q -T 5 -O /tmp/elysiumd-network-ports.json http://127.0.0.1:9080/api/v1/network/ports' 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'The product fixture did not return the network port inventory endpoint.'
    }
    $inventoryScpArguments = @(
      '-O',
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=no',
      '-o', "UserKnownHostsFile=$knownHostsPath",
      '-o', 'LogLevel=ERROR',
      '-o', 'ConnectTimeout=5',
      '-P', [string]$resolvedManagementHostPort,
      'root@127.0.0.1:/tmp/elysiumd-network-ports.json',
      $inventoryPath
    )
    $inventoryTransferOutput = (& scp @inventoryScpArguments 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($inventoryTransferLogPath, $inventoryTransferOutput, [System.Text.UTF8Encoding]::new($false))
    & ssh @sshArguments 'rm -f /tmp/elysiumd-network-ports.json' 2>$null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $inventoryPath -PathType Leaf)) {
      throw 'The network port inventory could not be copied from the QEMU guest.'
    }
    $contractValidator = Join-Path $projectRoot 'tests\Validate-NetworkPortInventory.mjs'
    $contractOutput = (& node $contractValidator $inventoryPath $PortCount 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($contractLogPath, $contractOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw "The QEMU network inventory failed the frontend contract. See $contractLogPath"
    }
    $contractResult = $contractOutput | ConvertFrom-Json -ErrorAction Stop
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
  $runError = 'The OpenWrt base image changed during a temporary-snapshot validation run.'
}
$validationFamily = if ($ValidateProductInventory) { 'NET-INVENTORY-QEMU' } else { 'NET-ENUM' }
$result = [ordered]@{
  validation = "$validationFamily-$('{0:d3}' -f $PortCount)"
  timestamp = $timestamp
  status = if ($runError) { 'FAILED' } else { 'PASS' }
  portCount = $PortCount
  release = $profile.buildBaseline.release
  kernel = $profile.buildBaseline.kernel
  temporarySnapshot = $true
  networksRestricted = $true
  managementBindAddress = '127.0.0.1'
  managementHostPort = $resolvedManagementHostPort
  baseImageHashBefore = $baseImageHashBefore
  baseImageHashAfter = $baseImageHashAfter
  baseImageUnmodified = $baseImageUnmodified
  actualPorts = @($actualPorts)
  productFixture = if ($ValidateProductInventory) { [ordered]@{
    filename = $productFixture.package.filename
    version = $productFixture.package.version
    sha256 = $productPackageHash
    sourceRevision = $productFixture.currentSource.revision
  } } else { $null }
  inventory = if ($ValidateProductInventory) { $inventoryPath } else { $null }
  frontendContract = $contractResult
  serialLog = $serialLogPath
  probe = $probePath
  qemuErrorLog = $qemuErrorPath
  error = $runError
}
[System.IO.File]::WriteAllText(
  $resultPath,
  ($result | ConvertTo-Json -Depth 6),
  [System.Text.UTF8Encoding]::new($false)
)

if ($runError) {
  throw "$runError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $result.validation
  Ports = $PortCount
  Names = @($actualPorts.KernelName) -join ','
  Driver = 'virtio_net'
  Contract = if ($ValidateProductInventory) { 'PASS' } else { 'not-requested' }
  NetworksRestricted = $true
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
