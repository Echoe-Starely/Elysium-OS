[CmdletBinding()]
param(
  [string]$ConfigurationPath,
  [string]$ImagePath,
  [string]$RuntimePath,
  [int]$TimeoutSeconds = 90
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedConfigurationPath) $configuration.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($configuration.disk.artifact)

& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -ConfigurationPath $resolvedConfigurationPath -RuntimePath $RuntimePath -RequireRuntime | Out-Null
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

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$serialLogPath = Join-Path $evidenceDirectory "openwrt-$timestamp-serial.log"
$qemuErrorPath = Join-Path $evidenceDirectory "openwrt-$timestamp-qemu-error.log"
$probePath = Join-Path $evidenceDirectory "openwrt-$timestamp-probe.txt"
$knownHostsPath = Join-Path $evidenceDirectory "openwrt-$timestamp-known-hosts"
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', 'Elysium-M0-N5105-Automated-Boot',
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

$process = $null
$probeOutput = $null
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
    '-p', [string]$ssh.hostPort,
    'root@127.0.0.1'
  )
  $probeCommand = '. /etc/openwrt_release; echo RELEASE=$DISTRIB_RELEASE; echo REVISION=$DISTRIB_REVISION; echo KERNEL=$(uname -r); command -v apk >/dev/null && echo PACKAGE_MANAGER=apk || echo PACKAGE_MANAGER=missing; echo LAN_DEVICE=$(uci -q get network.lan.device); echo WAN_DEVICE=$(uci -q get network.wan.device); test -e /sys/class/net/eth0 && echo ETH0=present || echo ETH0=missing; test -e /sys/class/net/eth1 && echo ETH1=present || echo ETH1=missing; uci -q show network | grep -q "=''eth0''" && echo LAN_ETH0=yes || echo LAN_ETH0=no'
  $sshDeadline = (Get-Date).AddSeconds(20)
  do {
    $probeOutput = (& ssh @sshArguments $probeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -eq 0) {
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $sshDeadline)
  if ($LASTEXITCODE -ne 0) {
    throw 'OpenWrt booted, but the loopback-only SSH fact probe did not become available.'
  }
  [System.IO.File]::WriteAllText($probePath, $probeOutput, [System.Text.UTF8Encoding]::new($false))

  $expectedFacts = [ordered]@{
    RELEASE = $profile.buildBaseline.release
    REVISION = $profile.buildBaseline.revision
    KERNEL = $profile.buildBaseline.kernel
    PACKAGE_MANAGER = $profile.buildBaseline.packageManager
    LAN_DEVICE = 'br-lan'
    WAN_DEVICE = 'eth1'
    ETH0 = 'present'
    ETH1 = 'present'
    LAN_ETH0 = 'yes'
  }
  $failures = [System.Collections.Generic.List[string]]::new()
  foreach ($fact in $expectedFacts.GetEnumerator()) {
    if ($probeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
      $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
    }
  }
  if ($failures.Count -gt 0) {
    throw ("OpenWrt runtime facts failed:`n- " + ($failures -join "`n- "))
  }
} finally {
  if ($process -and -not $process.HasExited) {
    Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
    Wait-Process -Id $process.Id -Timeout 5 -ErrorAction SilentlyContinue
  }
}

$baseImageHashAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($baseImageHashAfter -ne $baseImageHashBefore) {
  throw 'The OpenWrt base image changed during a temporary-snapshot validation run.'
}

[pscustomobject]@{
  Release = $profile.buildBaseline.release
  Kernel = $profile.buildBaseline.kernel
  PackageManager = $profile.buildBaseline.packageManager
  Lan = 'eth0 via br-lan'
  Wan = 'eth1'
  NetworksIsolated = $true
  BaseImageUnmodified = $true
  SerialLog = $serialLogPath
  Probe = $probePath
  Result = 'PASS'
}
