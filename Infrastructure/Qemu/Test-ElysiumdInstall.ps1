[CmdletBinding()]
param(
  [string]$ConfigurationPath,
  [string]$ImagePath,
  [string]$RuntimePath,
  [string]$PackagePath,
  [string]$ArtifactManifestPath,
  [int]$TimeoutSeconds = 90
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
if (-not $ArtifactManifestPath) {
  $ArtifactManifestPath = Join-Path $projectRoot 'platform\openwrt\package\elysiumd\validation-artifact.json'
}

$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$resolvedManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArtifactManifestPath)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedConfigurationPath) $configuration.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($configuration.disk.artifact)
$packageManifest = Get-Content -LiteralPath $resolvedManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop

& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $resolvedConfigurationPath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if (-not $runtime -or -not $runtime.Firmware) {
  throw 'QEMU and its x86-64 UEFI firmware are required.'
}
foreach ($client in @('ssh', 'scp')) {
  if (-not (Get-Command $client -ErrorAction SilentlyContinue)) {
    throw "The OpenSSH '$client' client is required."
  }
}

if (-not $ImagePath) {
  $imageFilename = $artifact.filename -replace '\.gz$', ''
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$imageFilename"
}
if (-not $PackagePath) {
  $PackagePath = Join-Path $projectRoot ".tmp\openwrt-artifacts\x86_64\apk\$($packageManifest.package.filename)"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)
$resolvedPackagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PackagePath)
if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
  throw "Prepared OpenWrt image not found: $resolvedImagePath"
}
if (-not (Test-Path -LiteralPath $resolvedPackagePath -PathType Leaf)) {
  throw "Validated elysiumd package not found: $resolvedPackagePath"
}

$packageFile = Get-Item -LiteralPath $resolvedPackagePath
$packageHash = (Get-FileHash -LiteralPath $resolvedPackagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($packageFile.Name -ne $packageManifest.package.filename) {
  throw "Package filename does not match the validation manifest: $($packageFile.Name)"
}
if ($packageFile.Length -ne [long]$packageManifest.package.bytes) {
  throw "Package size does not match the validation manifest: $($packageFile.Length)"
}
if ($packageHash -ne $packageManifest.package.sha256) {
  throw "Package SHA-256 does not match the validation manifest: $packageHash"
}

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidencePrefix = Join-Path $evidenceDirectory "pkg-install-001-$timestamp"
$serialLogPath = "$evidencePrefix-serial.log"
$qemuErrorPath = "$evidencePrefix-qemu-error.log"
$copyLogPath = "$evidencePrefix-scp.txt"
$installLogPath = "$evidencePrefix-apk-add.txt"
$probePath = "$evidencePrefix-probe.txt"
$resultPath = "$evidencePrefix-result.json"
$knownHostsPath = "$evidencePrefix-known-hosts"
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$guestPackagePath = "/tmp/$($packageManifest.package.filename)"

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-PKG-INSTALL-001',
  '-machine', $configuration.machine,
  '-m', [string]$configuration.memoryMiB,
  '-smp', [string]$configuration.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
  '-drive', "file=$resolvedImagePath,format=$($configuration.disk.format),if=$($configuration.disk.interface),snapshot=on",
  '-display', 'none',
  '-monitor', 'none',
  '-serial', "file:$serialLogPath",
  '-no-reboot'
)) {
  $arguments.Add($argument)
}

$ssh = $configuration.optionalLocalSsh
foreach ($network in @($configuration.networks)) {
  if ($network.backend -ne 'user' -or -not $network.restrict) {
    throw "Refusing to start non-isolated network '$($network.role)'."
  }
  $netdev = "user,id=$($network.role),restrict=on,net=$($network.ipv4Network),host=$($network.hostAddress)"
  if ($network.role -eq $ssh.networkRole) {
    $netdev += ",hostfwd=tcp:$($ssh.bindAddress):$($ssh.hostPort)-$($ssh.guestAddress):$($ssh.guestPort)"
  }
  $arguments.Add('-netdev')
  $arguments.Add($netdev)
  $arguments.Add('-device')
  $arguments.Add("$($network.model),netdev=$($network.role),mac=$($network.mac)")
}

$sshArguments = @(
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=no',
  '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR',
  '-o', 'ConnectTimeout=2',
  '-p', [string]$ssh.hostPort,
  'root@127.0.0.1'
)
$scpArguments = @(
  '-O',
  '-o', 'BatchMode=yes',
  '-o', 'StrictHostKeyChecking=no',
  '-o', "UserKnownHostsFile=$knownHostsPath",
  '-o', 'LogLevel=ERROR',
  '-o', 'ConnectTimeout=5',
  '-P', [string]$ssh.hostPort,
  $resolvedPackagePath,
  "root@127.0.0.1:$guestPackagePath"
)

$process = $null
$validationError = $null
$probeOutput = ''
$installOutput = ''
$baseImageHashAfter = $null
$failures = [System.Collections.Generic.List[string]]::new()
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

  $sshDeadline = (Get-Date).AddSeconds(20)
  do {
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) {
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $sshDeadline)
  if ($LASTEXITCODE -ne 0) {
    throw 'OpenWrt booted, but the loopback-only SSH connection did not become available.'
  }

  $copyOutput = (& scp @scpArguments 2>&1) -join "`n"
  [System.IO.File]::WriteAllText($copyLogPath, $copyOutput, [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'Failed to copy the validated APK into the QEMU temporary filesystem.'
  }

  $remoteHash = ((& ssh @sshArguments "sha256sum $guestPackagePath | cut -d' ' -f1" 2>$null) -join '').Trim()
  if ($LASTEXITCODE -ne 0 -or $remoteHash -ne $packageHash) {
    throw "Guest package SHA-256 mismatch. Expected $packageHash, received '$remoteHash'."
  }

  $installOutput = (& ssh @sshArguments "apk add --allow-untrusted $guestPackagePath" 2>&1) -join "`n"
  [System.IO.File]::WriteAllText($installLogPath, $installOutput, [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'APK installation failed inside the isolated QEMU snapshot.'
  }

  $probeCommand = @'
. /etc/openwrt_release
echo RELEASE=$DISTRIB_RELEASE
echo REVISION=$DISTRIB_REVISION
echo KERNEL=$(uname -r)
echo PACKAGE_SHA256=$(sha256sum /tmp/elysiumd-0.1.0-r1.apk | cut -d' ' -f1)
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_INSTALLED=yes || echo PACKAGE_INSTALLED=no
test -x /usr/sbin/elysiumd && echo BINARY_EXECUTABLE=yes || echo BINARY_EXECUTABLE=no
test -f /etc/config/elysiumd && echo CONFIG_PRESENT=yes || echo CONFIG_PRESENT=no
test -x /etc/init.d/elysiumd && echo INIT_EXECUTABLE=yes || echo INIT_EXECUTABLE=no
echo BINARY_MODE=$(ls -ld /usr/sbin/elysiumd | awk '{print $1}')
echo CONFIG_MODE=$(ls -ld /etc/config/elysiumd | awk '{print $1}')
echo INIT_MODE=$(ls -ld /etc/init.d/elysiumd | awk '{print $1}')
echo CONFIG_ENABLED=$(uci -q get elysiumd.main.enabled)
pidof elysiumd >/dev/null 2>&1 && echo PROCESS=present || echo PROCESS=absent
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK=present || echo STARTUP_LINK=absent
grep -q ':2378 ' /proc/net/tcp /proc/net/tcp6 2>/dev/null && echo PORT_9080=listening || echo PORT_9080=closed
wget -q -T 2 -O /tmp/elysiumd-health-check http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_ENDPOINT=reachable || echo HEALTH_ENDPOINT=unreachable
rm -f /tmp/elysiumd-health-check /tmp/elysiumd-0.1.0-r1.apk
'@
  $probeOutput = (& ssh @sshArguments $probeCommand 2>$null) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw 'The post-install fact probe failed inside QEMU.'
  }
  [System.IO.File]::WriteAllText($probePath, $probeOutput, [System.Text.UTF8Encoding]::new($false))

  $expectedFacts = [ordered]@{
    RELEASE = $profile.buildBaseline.release
    REVISION = $profile.buildBaseline.revision
    KERNEL = $profile.buildBaseline.kernel
    PACKAGE_SHA256 = $packageHash
    PACKAGE_INSTALLED = 'yes'
    BINARY_EXECUTABLE = 'yes'
    CONFIG_PRESENT = 'yes'
    INIT_EXECUTABLE = 'yes'
    BINARY_MODE = '-rwxr-xr-x'
    CONFIG_MODE = '-rw-------'
    INIT_MODE = '-rwxr-xr-x'
    CONFIG_ENABLED = '0'
    PROCESS = 'absent'
    STARTUP_LINK = 'present'
    PORT_9080 = 'closed'
    HEALTH_ENDPOINT = 'unreachable'
  }
  foreach ($fact in $expectedFacts.GetEnumerator()) {
    if ($probeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
      $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
    }
  }
  if ($failures.Count -gt 0) {
    throw ("Post-install facts failed:`n- " + ($failures -join "`n- "))
  }
} catch {
  $validationError = $_.Exception.Message
} finally {
  if ($process -and -not $process.HasExited) {
    Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
    Wait-Process -Id $process.Id -Timeout 5 -ErrorAction SilentlyContinue
  }
  $baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($baseImageHashAfter -ne $baseImageHashBefore) {
    $validationError = 'The OpenWrt base image changed during a temporary-snapshot validation run.'
  }

  $result = [ordered]@{
    validationId = 'PKG-INSTALL-001'
    status = if ($validationError) { 'FAIL' } else { 'PASS' }
    completedAt = (Get-Date).ToString('o')
    package = [ordered]@{
      filename = $packageFile.Name
      bytes = $packageFile.Length
      sha256 = $packageHash
    }
    openwrt = [ordered]@{
      release = $profile.buildBaseline.release
      revision = $profile.buildBaseline.revision
      kernel = $profile.buildBaseline.kernel
    }
    isolation = [ordered]@{
      temporaryDiskSnapshot = $true
      restrictedNetworks = $true
      sshBindAddress = $ssh.bindAddress
      sshHostPort = $ssh.hostPort
      baseImageHashBefore = $baseImageHashBefore
      baseImageHashAfter = $baseImageHashAfter
      baseImageUnmodified = ($baseImageHashAfter -eq $baseImageHashBefore)
    }
    evidence = [ordered]@{
      serialLog = $serialLogPath
      qemuErrorLog = $qemuErrorPath
      copyLog = $copyLogPath
      installLog = $installLogPath
      probe = $probePath
    }
    failure = $validationError
  }
  [System.IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
}

if ($validationError) {
  throw "PKG-INSTALL-001 failed: $validationError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = 'PKG-INSTALL-001'
  Package = $packageFile.Name
  PackageInstalled = $true
  DefaultServiceState = 'disabled and stopped'
  Port9080 = 'closed'
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
