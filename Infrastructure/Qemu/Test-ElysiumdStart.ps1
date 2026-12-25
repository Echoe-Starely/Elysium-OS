[CmdletBinding()]
param(
  [string]$ConfigurationPath,
  [string]$ImagePath,
  [string]$RuntimePath,
  [string]$PackagePath,
  [string]$ArtifactManifestPath,
  [string]$UpgradePackagePath,
  [string]$UpgradeArtifactManifestPath,
  [switch]$ValidateSnapshot,
  [switch]$ValidateStop,
  [switch]$ValidateReboot,
  [switch]$ValidateUpgrade,
  [switch]$ValidateRemove,
  [int]$TimeoutSeconds = 90
)

$ErrorActionPreference = 'Stop'
$selectedFormalGates = @($ValidateSnapshot, $ValidateStop, $ValidateReboot, $ValidateUpgrade, $ValidateRemove) | Where-Object { $_ }
if ($selectedFormalGates.Count -gt 1) {
  throw 'ValidateSnapshot, ValidateStop, ValidateReboot, ValidateUpgrade, and ValidateRemove are separate formal gates and cannot run together.'
}
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
if (-not $ArtifactManifestPath) {
  $ArtifactManifestPath = Join-Path $projectRoot 'platform\openwrt\package\elysiumd\validation-artifact.json'
}
if ($ValidateUpgrade -and -not $UpgradeArtifactManifestPath) {
  $UpgradeArtifactManifestPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-upgrade-fixture\elysiumd-0.1.0-r2.json'
}

$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$resolvedManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArtifactManifestPath)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedConfigurationPath) $configuration.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($configuration.disk.artifact)
$packageManifest = Get-Content -LiteralPath $resolvedManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$upgradeManifest = $null
$resolvedUpgradeManifestPath = $null
if ($ValidateUpgrade) {
  $resolvedUpgradeManifestPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($UpgradeArtifactManifestPath)
  if (-not (Test-Path -LiteralPath $resolvedUpgradeManifestPath -PathType Leaf)) {
    throw "Upgrade fixture manifest not found: $resolvedUpgradeManifestPath"
  }
  $upgradeManifest = Get-Content -LiteralPath $resolvedUpgradeManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
  if (-not $upgradeManifest.testOnly -or $upgradeManifest.package.name -ne 'elysiumd' -or $upgradeManifest.package.version -ne '0.1.0-r2' -or $upgradeManifest.derivedFrom.validatedRelease -ne $packageManifest.package.version) {
    throw 'The upgrade fixture manifest does not describe the controlled r1-to-r2 validation package.'
  }
}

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
if ($ValidateUpgrade -and -not $UpgradePackagePath) {
  $UpgradePackagePath = Join-Path $projectRoot ".tmp\openwrt-artifacts\x86_64\apk-upgrade-fixture\$($upgradeManifest.package.filename)"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)
$resolvedPackagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PackagePath)
$resolvedUpgradePackagePath = if ($ValidateUpgrade) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($UpgradePackagePath) } else { $null }
if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
  throw "Prepared OpenWrt image not found: $resolvedImagePath"
}
if (-not (Test-Path -LiteralPath $resolvedPackagePath -PathType Leaf)) {
  throw "Validated elysiumd package not found: $resolvedPackagePath"
}
if ($ValidateUpgrade -and -not (Test-Path -LiteralPath $resolvedUpgradePackagePath -PathType Leaf)) {
  throw "Upgrade fixture package not found: $resolvedUpgradePackagePath"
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
$upgradePackageFile = $null
$upgradePackageHash = $null
if ($ValidateUpgrade) {
  $upgradePackageFile = Get-Item -LiteralPath $resolvedUpgradePackagePath
  $upgradePackageHash = (Get-FileHash -LiteralPath $resolvedUpgradePackagePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($upgradePackageFile.Name -ne $upgradeManifest.package.filename -or $upgradePackageFile.Length -ne [long]$upgradeManifest.package.bytes -or $upgradePackageHash -ne $upgradeManifest.package.sha256) {
    throw 'Upgrade fixture filename, size, or SHA-256 does not match its manifest.'
  }
}

$evidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
New-Item -ItemType Directory -Path $evidenceDirectory -Force | Out-Null
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$validationId = if ($ValidateSnapshot) { 'API-SNAPSHOT-001' } elseif ($ValidateStop) { 'PKG-STOP-001' } elseif ($ValidateReboot) { 'PKG-REBOOT-001' } elseif ($ValidateUpgrade) { 'PKG-UPGRADE-001' } elseif ($ValidateRemove) { 'PKG-REMOVE-001' } else { 'PKG-START-001' }
$evidenceName = if ($ValidateSnapshot) { 'api-snapshot-001' } elseif ($ValidateStop) { 'pkg-stop-001' } elseif ($ValidateReboot) { 'pkg-reboot-001' } elseif ($ValidateUpgrade) { 'pkg-upgrade-001' } elseif ($ValidateRemove) { 'pkg-remove-001' } else { 'pkg-start-001' }
$evidencePrefix = Join-Path $evidenceDirectory "$evidenceName-$timestamp"
$serialLogPath = "$evidencePrefix-serial.log"
$qemuErrorPath = "$evidencePrefix-qemu-error.log"
$copyLogPath = "$evidencePrefix-scp.txt"
$installLogPath = "$evidencePrefix-apk-add.txt"
$startLogPath = "$evidencePrefix-service-start.txt"
$serviceStatePath = "$evidencePrefix-procd.json"
$probePath = "$evidencePrefix-probe.txt"
$snapshotPath = "$evidencePrefix-system-snapshot.json"
$snapshotFetchLogPath = "$evidencePrefix-snapshot-fetch.txt"
$snapshotTransferLogPath = "$evidencePrefix-snapshot-scp.txt"
$directSnapshotLogPath = "$evidencePrefix-direct-snapshot.txt"
$contractLogPath = "$evidencePrefix-contract.txt"
$stopLogPath = "$evidencePrefix-service-stop.txt"
$stoppedServiceStatePath = "$evidencePrefix-procd-after-stop.json"
$stopProbePath = "$evidencePrefix-stop-probe.txt"
$defaultRebootProbePath = "$evidencePrefix-default-disabled-after-reboot.txt"
$enabledRebootProbePath = "$evidencePrefix-enabled-after-reboot.txt"
$enabledRebootServiceStatePath = "$evidencePrefix-procd-after-enabled-reboot.json"
$upgradeCopyLogPath = "$evidencePrefix-upgrade-scp.txt"
$upgradeLogPath = "$evidencePrefix-apk-upgrade.txt"
$preUpgradeStatePath = "$evidencePrefix-before-upgrade.txt"
$postUpgradeProbePath = "$evidencePrefix-after-upgrade.txt"
$postUpgradeRebootProbePath = "$evidencePrefix-after-upgrade-reboot.txt"
$postUpgradeRebootServiceStatePath = "$evidencePrefix-procd-after-upgrade-reboot.json"
$removeLogPath = "$evidencePrefix-apk-remove.txt"
$removeProbePath = "$evidencePrefix-after-remove.txt"
$reinstallCopyLogPath = "$evidencePrefix-reinstall-scp.txt"
$reinstallLogPath = "$evidencePrefix-apk-reinstall.txt"
$purgeLogPath = "$evidencePrefix-apk-purge.txt"
$purgeProbePath = "$evidencePrefix-after-purge.txt"
$resultPath = "$evidencePrefix-result.json"
$knownHostsPath = "$evidencePrefix-known-hosts"
$baseImageHashBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
$guestPackagePath = "/tmp/$($packageManifest.package.filename)"
$guestUpgradePackagePath = if ($ValidateUpgrade) { "/tmp/$($upgradeManifest.package.filename)" } else { $null }

$arguments = [System.Collections.Generic.List[string]]::new()
foreach ($argument in @(
  '-name', "Elysium-$validationId",
  '-machine', $configuration.machine,
  '-m', [string]$configuration.memoryMiB,
  '-smp', [string]$configuration.cpus,
  '-drive', "if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
  '-drive', "file=$resolvedImagePath,format=$($configuration.disk.format),if=$($configuration.disk.interface),snapshot=on",
  '-display', 'none',
  '-monitor', 'none',
  '-serial', "file:$serialLogPath"
)) {
  $arguments.Add($argument)
}
if (-not ($ValidateReboot -or $ValidateUpgrade)) {
  $arguments.Add('-no-reboot')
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
$upgradeScpArguments = if ($ValidateUpgrade) {
  @(
    '-O',
    '-o', 'BatchMode=yes',
    '-o', 'StrictHostKeyChecking=no',
    '-o', "UserKnownHostsFile=$knownHostsPath",
    '-o', 'LogLevel=ERROR',
    '-o', 'ConnectTimeout=5',
    '-P', [string]$ssh.hostPort,
    $resolvedUpgradePackagePath,
    "root@127.0.0.1:$guestUpgradePackagePath"
  )
} else {
  @()
}

function Wait-ElysiumGuestReboot {
  param([string]$Phase)

  $disconnectDeadline = (Get-Date).AddSeconds(20)
  $disconnected = $false
  do {
    if ($process.HasExited) {
      throw "QEMU exited instead of rebooting during $Phase."
    }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -ne 0) {
      $disconnected = $true
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $disconnectDeadline)
  if (-not $disconnected) {
    throw "The guest did not disconnect for $Phase within 20 seconds."
  }

  $readyDeadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    if ($process.HasExited) {
      throw "QEMU exited before OpenWrt returned from $Phase."
    }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) {
      return
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $readyDeadline)
  throw "OpenWrt did not restore SSH within $TimeoutSeconds seconds after $Phase."
}

$process = $null
$validationError = $null
$probeOutput = ''
$serviceStateOutput = ''
$baseImageHashAfter = $null
$initialBootId = $null
$defaultRebootBootId = $null
$enabledRebootBootId = $null
$postUpgradeRebootBootId = $null
$preUpgradeStateOutput = ''
$postUpgradeProbeOutput = ''
$postUpgradeRebootProbeOutput = ''
$postUpgradeRebootServiceStateOutput = ''
$immediateUpgradeProcessReplacement = $null
$removeProbeOutput = ''
$purgeProbeOutput = ''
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
  if ($ValidateReboot -or $ValidateUpgrade) {
    $initialBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or -not $initialBootId) {
      throw 'Unable to capture the initial kernel boot identifier.'
    }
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

  if ($ValidateReboot) {
    & ssh @sshArguments 'reboot' 2>$null
    Wait-ElysiumGuestReboot -Phase 'the default-disabled reboot'
    $defaultRebootBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or -not $defaultRebootBootId -or $defaultRebootBootId -eq $initialBootId) {
      throw 'The kernel boot identifier did not change after the default-disabled reboot.'
    }

    $defaultRebootProbeCommand = @'
echo CONFIG_AFTER_DEFAULT_REBOOT=$(uci -q get elysiumd.main.enabled)
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_AFTER_DEFAULT_REBOOT=installed || echo PACKAGE_AFTER_DEFAULT_REBOOT=missing
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_DEFAULT_REBOOT=present || echo STARTUP_LINK_AFTER_DEFAULT_REBOOT=absent
pidof elysiumd >/dev/null 2>&1 && echo PROCESS_AFTER_DEFAULT_REBOOT=present || echo PROCESS_AFTER_DEFAULT_REBOOT=absent
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-default-reboot-procd.json
grep -q '"running": true' /tmp/elysiumd-default-reboot-procd.json && echo PROCD_RUNNING_AFTER_DEFAULT_REBOOT=yes || echo PROCD_RUNNING_AFTER_DEFAULT_REBOOT=no
echo LISTEN_ENDPOINTS_AFTER_DEFAULT_REBOOT=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_DEFAULT_REBOOT=reachable || echo HEALTH_AFTER_DEFAULT_REBOOT=unreachable
rm -f /tmp/elysiumd-default-reboot-procd.json
'@
    $defaultRebootProbeOutput = (& ssh @sshArguments $defaultRebootProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The default-disabled post-reboot probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($defaultRebootProbePath, $defaultRebootProbeOutput, [System.Text.UTF8Encoding]::new($false))

    $expectedDefaultRebootFacts = [ordered]@{
      CONFIG_AFTER_DEFAULT_REBOOT = '0'
      PACKAGE_AFTER_DEFAULT_REBOOT = 'installed'
      STARTUP_LINK_AFTER_DEFAULT_REBOOT = 'present'
      PROCESS_AFTER_DEFAULT_REBOOT = 'absent'
      PROCD_RUNNING_AFTER_DEFAULT_REBOOT = 'no'
      LISTEN_ENDPOINTS_AFTER_DEFAULT_REBOOT = ''
      HEALTH_AFTER_DEFAULT_REBOOT = 'unreachable'
    }
    foreach ($fact in $expectedDefaultRebootFacts.GetEnumerator()) {
      if ($defaultRebootProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($failures.Count -gt 0) {
      throw ("Default-disabled reboot facts failed:`n- " + ($failures -join "`n- "))
    }
  }

  if ($ValidateUpgrade -or $ValidateRemove) {
    $prepareUpgradeConfiguration = @'
uci set elysiumd.main.validation_marker='preserve-r1-to-r2'
uci commit elysiumd
'@
    & ssh @sshArguments $prepareUpgradeConfiguration 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to create the controlled user configuration before the lifecycle validation.'
    }
  }

  $enableCommand = @'
uci set elysiumd.main.enabled='1'
uci commit elysiumd
/etc/init.d/elysiumd restart
'@
  $startOutput = (& ssh @sshArguments $enableCommand 2>&1) -join "`n"
  [System.IO.File]::WriteAllText($startLogPath, $startOutput, [System.Text.UTF8Encoding]::new($false))
  if ($LASTEXITCODE -ne 0) {
    throw 'Failed to explicitly enable and start elysiumd through its procd init script.'
  }

  $serviceDeadline = (Get-Date).AddSeconds(15)
  do {
    & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
    if ($LASTEXITCODE -eq 0) {
      break
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $serviceDeadline)
  if ($LASTEXITCODE -ne 0) {
    throw 'elysiumd did not become healthy within 15 seconds after the explicit start request.'
  }

  $serviceQuery = @'
ubus call service list '{"name":"elysiumd"}'
'@
  $serviceStateOutput = (& ssh @sshArguments $serviceQuery 2>$null) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw 'Unable to read the elysiumd procd state through ubus.'
  }
  [System.IO.File]::WriteAllText($serviceStatePath, $serviceStateOutput, [System.Text.UTF8Encoding]::new($false))

  $probeCommand = @'
. /etc/openwrt_release
echo RELEASE=$DISTRIB_RELEASE
echo REVISION=$DISTRIB_REVISION
echo KERNEL=$(uname -r)
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_INSTALLED=yes || echo PACKAGE_INSTALLED=no
echo CONFIG_ENABLED=$(uci -q get elysiumd.main.enabled)
PID=$(pidof elysiumd | awk '{print $1}')
test -n "$PID" && echo PROCESS=present || echo PROCESS=absent
echo PROCESS_EXECUTABLE=$(readlink /proc/$PID/exe 2>/dev/null)
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-procd.json
grep -q '"elysiumd"' /tmp/elysiumd-procd.json && echo PROCD_REGISTERED=yes || echo PROCD_REGISTERED=no
grep -q '"running": true' /tmp/elysiumd-procd.json && echo PROCD_RUNNING=yes || echo PROCD_RUNNING=no
echo LISTEN_ENDPOINTS=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
awk '$4 == "0A" && $2 ~ /:2378$/ && $2 != "0100007F:2378" { found=1 } END { exit found ? 0 : 1 }' /proc/net/tcp /proc/net/tcp6 && echo NON_LOOPBACK_LISTENER=yes || echo NON_LOOPBACK_LISTENER=no
HEALTH_BODY=$(wget -q -T 2 -O - http://127.0.0.1:9080/healthz)
test $? -eq 0 && echo HEALTH_ENDPOINT=reachable || echo HEALTH_ENDPOINT=unreachable
echo HEALTH_BODY=$HEALTH_BODY
wget -q -T 2 -O /dev/null http://192.168.1.1:9080/healthz >/dev/null 2>&1 && echo LAN_HEALTH_ENDPOINT=reachable || echo LAN_HEALTH_ENDPOINT=unreachable
rm -f /tmp/elysiumd-procd.json /tmp/elysiumd-0.1.0-r1.apk
'@
  $probeOutput = (& ssh @sshArguments $probeCommand 2>$null) -join "`n"
  if ($LASTEXITCODE -ne 0) {
    throw 'The post-start fact probe failed inside QEMU.'
  }
  [System.IO.File]::WriteAllText($probePath, $probeOutput, [System.Text.UTF8Encoding]::new($false))

  $expectedFacts = [ordered]@{
    RELEASE = $profile.buildBaseline.release
    REVISION = $profile.buildBaseline.revision
    KERNEL = $profile.buildBaseline.kernel
    PACKAGE_INSTALLED = 'yes'
    CONFIG_ENABLED = '1'
    PROCESS = 'present'
    PROCESS_EXECUTABLE = '/usr/sbin/elysiumd'
    PROCD_REGISTERED = 'yes'
    PROCD_RUNNING = 'yes'
    LISTEN_ENDPOINTS = '0100007F:2378'
    NON_LOOPBACK_LISTENER = 'no'
    HEALTH_ENDPOINT = 'reachable'
    LAN_HEALTH_ENDPOINT = 'unreachable'
  }
  foreach ($fact in $expectedFacts.GetEnumerator()) {
    if ($probeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
      $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
    }
  }
  foreach ($healthFact in @('"status":"ok"', '"service":"elysiumd"', '"source":"openwrt"', '"readOnly":true')) {
    if ($probeOutput -notmatch [regex]::Escape($healthFact)) {
      $failures.Add("HEALTH_BODY missing $healthFact.")
    }
  }
  if ($serviceStateOutput -notmatch '"elysiumd"' -or $serviceStateOutput -notmatch '"running": true') {
    $failures.Add('The saved procd state does not report a running elysiumd instance.')
  }
  if ($failures.Count -gt 0) {
    throw ("Post-start facts failed:`n- " + ($failures -join "`n- "))
  }

  if ($ValidateReboot) {
    & ssh @sshArguments 'reboot' 2>$null
    Wait-ElysiumGuestReboot -Phase 'the explicitly-enabled reboot'
    $enabledRebootBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or -not $enabledRebootBootId -or $enabledRebootBootId -eq $defaultRebootBootId) {
      throw 'The kernel boot identifier did not change after the explicitly-enabled reboot.'
    }

    $enabledServiceDeadline = (Get-Date).AddSeconds(15)
    do {
      & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
      if ($LASTEXITCODE -eq 0) {
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $enabledServiceDeadline)
    if ($LASTEXITCODE -ne 0) {
      throw 'elysiumd did not automatically return to a healthy state after the explicitly-enabled reboot.'
    }

    $enabledRebootServiceStateOutput = (& ssh @sshArguments $serviceQuery 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to read the elysiumd procd state after the explicitly-enabled reboot.'
    }
    [System.IO.File]::WriteAllText($enabledRebootServiceStatePath, $enabledRebootServiceStateOutput, [System.Text.UTF8Encoding]::new($false))

    $enabledRebootProbeCommand = @'
echo CONFIG_AFTER_ENABLED_REBOOT=$(uci -q get elysiumd.main.enabled)
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_AFTER_ENABLED_REBOOT=installed || echo PACKAGE_AFTER_ENABLED_REBOOT=missing
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_ENABLED_REBOOT=present || echo STARTUP_LINK_AFTER_ENABLED_REBOOT=absent
PID=$(pidof elysiumd | awk '{print $1}')
test -n "$PID" && echo PROCESS_AFTER_ENABLED_REBOOT=present || echo PROCESS_AFTER_ENABLED_REBOOT=absent
echo PROCESS_EXECUTABLE_AFTER_ENABLED_REBOOT=$(readlink /proc/$PID/exe 2>/dev/null)
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-enabled-reboot-procd.json
grep -q '"running": true' /tmp/elysiumd-enabled-reboot-procd.json && echo PROCD_RUNNING_AFTER_ENABLED_REBOOT=yes || echo PROCD_RUNNING_AFTER_ENABLED_REBOOT=no
echo LISTEN_ENDPOINTS_AFTER_ENABLED_REBOOT=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
awk '$4 == "0A" && $2 ~ /:2378$/ && $2 != "0100007F:2378" { found=1 } END { exit found ? 0 : 1 }' /proc/net/tcp /proc/net/tcp6 && echo NON_LOOPBACK_AFTER_ENABLED_REBOOT=yes || echo NON_LOOPBACK_AFTER_ENABLED_REBOOT=no
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_ENABLED_REBOOT=reachable || echo HEALTH_AFTER_ENABLED_REBOOT=unreachable
wget -q -T 2 -O /dev/null http://192.168.1.1:9080/healthz >/dev/null 2>&1 && echo LAN_HEALTH_AFTER_ENABLED_REBOOT=reachable || echo LAN_HEALTH_AFTER_ENABLED_REBOOT=unreachable
rm -f /tmp/elysiumd-enabled-reboot-procd.json
'@
    $enabledRebootProbeOutput = (& ssh @sshArguments $enabledRebootProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The explicitly-enabled post-reboot probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($enabledRebootProbePath, $enabledRebootProbeOutput, [System.Text.UTF8Encoding]::new($false))

    $expectedEnabledRebootFacts = [ordered]@{
      CONFIG_AFTER_ENABLED_REBOOT = '1'
      PACKAGE_AFTER_ENABLED_REBOOT = 'installed'
      STARTUP_LINK_AFTER_ENABLED_REBOOT = 'present'
      PROCESS_AFTER_ENABLED_REBOOT = 'present'
      PROCESS_EXECUTABLE_AFTER_ENABLED_REBOOT = '/usr/sbin/elysiumd'
      PROCD_RUNNING_AFTER_ENABLED_REBOOT = 'yes'
      LISTEN_ENDPOINTS_AFTER_ENABLED_REBOOT = '0100007F:2378'
      NON_LOOPBACK_AFTER_ENABLED_REBOOT = 'no'
      HEALTH_AFTER_ENABLED_REBOOT = 'reachable'
      LAN_HEALTH_AFTER_ENABLED_REBOOT = 'unreachable'
    }
    foreach ($fact in $expectedEnabledRebootFacts.GetEnumerator()) {
      if ($enabledRebootProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($enabledRebootServiceStateOutput -notmatch '"running": true') {
      $failures.Add('The saved procd state does not report a running instance after the explicitly-enabled reboot.')
    }
    if ($failures.Count -gt 0) {
      throw ("Explicitly-enabled reboot facts failed:`n- " + ($failures -join "`n- "))
    }
  }

  if ($ValidateUpgrade) {
    $preUpgradeStateCommand = @'
echo PACKAGE_BEFORE_UPGRADE_JSON=$(apk query --from installed --match name --fields name,version --format json elysiumd 2>/dev/null | tr -d '\n')
echo CONFIG_HASH_BEFORE_UPGRADE=$(sha256sum /etc/config/elysiumd | cut -d' ' -f1)
echo CONFIG_ENABLED_BEFORE_UPGRADE=$(uci -q get elysiumd.main.enabled)
echo CONFIG_MARKER_BEFORE_UPGRADE=$(uci -q get elysiumd.main.validation_marker)
pidof elysiumd >/dev/null 2>&1 && echo PROCESS_BEFORE_UPGRADE=present || echo PROCESS_BEFORE_UPGRADE=absent
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_BEFORE_UPGRADE=reachable || echo HEALTH_BEFORE_UPGRADE=unreachable
'@
    $preUpgradeStateOutput = (& ssh @sshArguments $preUpgradeStateCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to capture the pre-upgrade package, configuration, and service state.'
    }
    [System.IO.File]::WriteAllText($preUpgradeStatePath, $preUpgradeStateOutput, [System.Text.UTF8Encoding]::new($false))
    foreach ($requiredLine in @(
      'CONFIG_ENABLED_BEFORE_UPGRADE=1',
      'CONFIG_MARKER_BEFORE_UPGRADE=preserve-r1-to-r2',
      'PROCESS_BEFORE_UPGRADE=present',
      'HEALTH_BEFORE_UPGRADE=reachable'
    )) {
      if ($preUpgradeStateOutput -notmatch ('(?m)^' + [regex]::Escape($requiredLine) + '$')) {
        $failures.Add("Pre-upgrade state missing '$requiredLine'.")
      }
    }
    if ($preUpgradeStateOutput -notmatch '(?m)^PACKAGE_BEFORE_UPGRADE_JSON=.*"name"\s*:\s*"elysiumd"' -or
        $preUpgradeStateOutput -notmatch ('(?m)^PACKAGE_BEFORE_UPGRADE_JSON=.*"version"\s*:\s*"' + [regex]::Escape([string]$packageManifest.package.version) + '"')) {
      $failures.Add("The APK 3 installed-package query did not report elysiumd $($packageManifest.package.version) before upgrade.")
    }
    $preUpgradeConfigHashMatch = [regex]::Match($preUpgradeStateOutput, '(?m)^CONFIG_HASH_BEFORE_UPGRADE=([0-9a-f]{64})$')
    if (-not $preUpgradeConfigHashMatch.Success) {
      $failures.Add('The pre-upgrade configuration SHA-256 was not captured.')
    }
    if ($failures.Count -gt 0) {
      throw ("Pre-upgrade facts failed:`n- " + ($failures -join "`n- "))
    }
    $preUpgradeConfigHash = $preUpgradeConfigHashMatch.Groups[1].Value

    $upgradeCopyOutput = (& scp @upgradeScpArguments 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($upgradeCopyLogPath, $upgradeCopyOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'Failed to copy the controlled r2 fixture into the QEMU temporary filesystem.'
    }
    $remoteUpgradeHash = ((& ssh @sshArguments "sha256sum $guestUpgradePackagePath | cut -d' ' -f1" 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or $remoteUpgradeHash -ne $upgradePackageHash) {
      throw "Guest upgrade fixture SHA-256 mismatch. Expected $upgradePackageHash, received '$remoteUpgradeHash'."
    }

    $upgradeOutput = (& ssh @sshArguments "apk add --allow-untrusted $guestUpgradePackagePath" 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($upgradeLogPath, $upgradeOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'APK did not complete the controlled r1-to-r2 upgrade.'
    }

    $postUpgradeDeadline = (Get-Date).AddSeconds(15)
    do {
      & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
      if ($LASTEXITCODE -eq 0) {
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $postUpgradeDeadline)
    if ($LASTEXITCODE -ne 0) {
      throw 'elysiumd did not remain or return healthy within 15 seconds after the package upgrade.'
    }

    $postUpgradeProbeCommand = @'
echo PACKAGE_AFTER_UPGRADE_JSON=$(apk query --from installed --match name --fields name,version --format json elysiumd 2>/dev/null | tr -d '\n')
echo CONFIG_HASH_AFTER_UPGRADE=$(sha256sum /etc/config/elysiumd | cut -d' ' -f1)
echo CONFIG_ENABLED_AFTER_UPGRADE=$(uci -q get elysiumd.main.enabled)
echo CONFIG_MARKER_AFTER_UPGRADE=$(uci -q get elysiumd.main.validation_marker)
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_UPGRADE=present || echo STARTUP_LINK_AFTER_UPGRADE=absent
PID=$(pidof elysiumd | awk '{print $1}')
test -n "$PID" && echo PROCESS_AFTER_UPGRADE=present || echo PROCESS_AFTER_UPGRADE=absent
echo PROCESS_EXECUTABLE_AFTER_UPGRADE=$(readlink /proc/$PID/exe 2>/dev/null)
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-after-upgrade-procd.json
grep -q '"running": true' /tmp/elysiumd-after-upgrade-procd.json && echo PROCD_RUNNING_AFTER_UPGRADE=yes || echo PROCD_RUNNING_AFTER_UPGRADE=no
echo LISTEN_ENDPOINTS_AFTER_UPGRADE=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
awk '$4 == "0A" && $2 ~ /:2378$/ && $2 != "0100007F:2378" { found=1 } END { exit found ? 0 : 1 }' /proc/net/tcp /proc/net/tcp6 && echo NON_LOOPBACK_AFTER_UPGRADE=yes || echo NON_LOOPBACK_AFTER_UPGRADE=no
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_UPGRADE=reachable || echo HEALTH_AFTER_UPGRADE=unreachable
wget -q -T 2 -O /dev/null http://192.168.1.1:9080/healthz >/dev/null 2>&1 && echo LAN_HEALTH_AFTER_UPGRADE=reachable || echo LAN_HEALTH_AFTER_UPGRADE=unreachable
rm -f /tmp/elysiumd-after-upgrade-procd.json
'@
    $postUpgradeProbeOutput = (& ssh @sshArguments $postUpgradeProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The immediate post-upgrade probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($postUpgradeProbePath, $postUpgradeProbeOutput, [System.Text.UTF8Encoding]::new($false))
    $expectedPostUpgradeFacts = [ordered]@{
      CONFIG_HASH_AFTER_UPGRADE = $preUpgradeConfigHash
      CONFIG_ENABLED_AFTER_UPGRADE = '1'
      CONFIG_MARKER_AFTER_UPGRADE = 'preserve-r1-to-r2'
      STARTUP_LINK_AFTER_UPGRADE = 'present'
      PROCESS_AFTER_UPGRADE = 'present'
      PROCD_RUNNING_AFTER_UPGRADE = 'yes'
      LISTEN_ENDPOINTS_AFTER_UPGRADE = '0100007F:2378'
      NON_LOOPBACK_AFTER_UPGRADE = 'no'
      HEALTH_AFTER_UPGRADE = 'reachable'
      LAN_HEALTH_AFTER_UPGRADE = 'unreachable'
    }
    foreach ($fact in $expectedPostUpgradeFacts.GetEnumerator()) {
      if ($postUpgradeProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($postUpgradeProbeOutput -notmatch '(?m)^PACKAGE_AFTER_UPGRADE_JSON=.*"name"\s*:\s*"elysiumd"' -or
        $postUpgradeProbeOutput -notmatch ('(?m)^PACKAGE_AFTER_UPGRADE_JSON=.*"version"\s*:\s*"' + [regex]::Escape([string]$upgradeManifest.package.version) + '"')) {
      $failures.Add("The APK 3 installed-package query did not report elysiumd $($upgradeManifest.package.version) immediately after upgrade.")
    }
    $postUpgradeExecutableMatch = [regex]::Match($postUpgradeProbeOutput, '(?m)^PROCESS_EXECUTABLE_AFTER_UPGRADE=(.+)$')
    if (-not $postUpgradeExecutableMatch.Success) {
      $failures.Add('The immediate post-upgrade process executable was not captured.')
    } elseif ($postUpgradeExecutableMatch.Groups[1].Value -eq '/usr/sbin/elysiumd') {
      $immediateUpgradeProcessReplacement = 'restarted-on-upgrade'
    } elseif ($postUpgradeExecutableMatch.Groups[1].Value -eq '/usr/sbin/elysiumd (deleted)') {
      $immediateUpgradeProcessReplacement = 'existing-process-continued-until-reboot'
    } else {
      $failures.Add("Unexpected immediate post-upgrade process executable '$($postUpgradeExecutableMatch.Groups[1].Value)'.")
    }
    if ($failures.Count -gt 0) {
      throw ("Immediate post-upgrade facts failed:`n- " + ($failures -join "`n- "))
    }

    & ssh @sshArguments 'reboot' 2>$null
    Wait-ElysiumGuestReboot -Phase 'the post-upgrade reboot'
    $postUpgradeRebootBootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or -not $postUpgradeRebootBootId -or $postUpgradeRebootBootId -eq $initialBootId) {
      throw 'The kernel boot identifier did not change after the post-upgrade reboot.'
    }

    $postUpgradeRebootDeadline = (Get-Date).AddSeconds(15)
    do {
      & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
      if ($LASTEXITCODE -eq 0) {
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $postUpgradeRebootDeadline)
    if ($LASTEXITCODE -ne 0) {
      throw 'elysiumd did not automatically recover after rebooting the upgraded system.'
    }

    $postUpgradeRebootServiceStateOutput = (& ssh @sshArguments $serviceQuery 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to read procd state after rebooting the upgraded system.'
    }
    [System.IO.File]::WriteAllText($postUpgradeRebootServiceStatePath, $postUpgradeRebootServiceStateOutput, [System.Text.UTF8Encoding]::new($false))

    $postUpgradeRebootProbeCommand = @'
echo PACKAGE_AFTER_UPGRADE_REBOOT_JSON=$(apk query --from installed --match name --fields name,version --format json elysiumd 2>/dev/null | tr -d '\n')
echo CONFIG_HASH_AFTER_UPGRADE_REBOOT=$(sha256sum /etc/config/elysiumd | cut -d' ' -f1)
echo CONFIG_ENABLED_AFTER_UPGRADE_REBOOT=$(uci -q get elysiumd.main.enabled)
echo CONFIG_MARKER_AFTER_UPGRADE_REBOOT=$(uci -q get elysiumd.main.validation_marker)
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_UPGRADE_REBOOT=present || echo STARTUP_LINK_AFTER_UPGRADE_REBOOT=absent
PID=$(pidof elysiumd | awk '{print $1}')
test -n "$PID" && echo PROCESS_AFTER_UPGRADE_REBOOT=present || echo PROCESS_AFTER_UPGRADE_REBOOT=absent
echo PROCESS_EXECUTABLE_AFTER_UPGRADE_REBOOT=$(readlink /proc/$PID/exe 2>/dev/null)
echo LISTEN_ENDPOINTS_AFTER_UPGRADE_REBOOT=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
awk '$4 == "0A" && $2 ~ /:2378$/ && $2 != "0100007F:2378" { found=1 } END { exit found ? 0 : 1 }' /proc/net/tcp /proc/net/tcp6 && echo NON_LOOPBACK_AFTER_UPGRADE_REBOOT=yes || echo NON_LOOPBACK_AFTER_UPGRADE_REBOOT=no
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_UPGRADE_REBOOT=reachable || echo HEALTH_AFTER_UPGRADE_REBOOT=unreachable
wget -q -T 2 -O /dev/null http://192.168.1.1:9080/healthz >/dev/null 2>&1 && echo LAN_HEALTH_AFTER_UPGRADE_REBOOT=reachable || echo LAN_HEALTH_AFTER_UPGRADE_REBOOT=unreachable
rm -f /tmp/elysiumd-0.1.0-r2.apk
'@
    $postUpgradeRebootProbeOutput = (& ssh @sshArguments $postUpgradeRebootProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The post-upgrade reboot probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($postUpgradeRebootProbePath, $postUpgradeRebootProbeOutput, [System.Text.UTF8Encoding]::new($false))
    $expectedPostUpgradeRebootFacts = [ordered]@{
      CONFIG_HASH_AFTER_UPGRADE_REBOOT = $preUpgradeConfigHash
      CONFIG_ENABLED_AFTER_UPGRADE_REBOOT = '1'
      CONFIG_MARKER_AFTER_UPGRADE_REBOOT = 'preserve-r1-to-r2'
      STARTUP_LINK_AFTER_UPGRADE_REBOOT = 'present'
      PROCESS_AFTER_UPGRADE_REBOOT = 'present'
      PROCESS_EXECUTABLE_AFTER_UPGRADE_REBOOT = '/usr/sbin/elysiumd'
      LISTEN_ENDPOINTS_AFTER_UPGRADE_REBOOT = '0100007F:2378'
      NON_LOOPBACK_AFTER_UPGRADE_REBOOT = 'no'
      HEALTH_AFTER_UPGRADE_REBOOT = 'reachable'
      LAN_HEALTH_AFTER_UPGRADE_REBOOT = 'unreachable'
    }
    foreach ($fact in $expectedPostUpgradeRebootFacts.GetEnumerator()) {
      if ($postUpgradeRebootProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($postUpgradeRebootProbeOutput -notmatch '(?m)^PACKAGE_AFTER_UPGRADE_REBOOT_JSON=.*"name"\s*:\s*"elysiumd"' -or
        $postUpgradeRebootProbeOutput -notmatch ('(?m)^PACKAGE_AFTER_UPGRADE_REBOOT_JSON=.*"version"\s*:\s*"' + [regex]::Escape([string]$upgradeManifest.package.version) + '"')) {
      $failures.Add("The APK 3 installed-package query did not report elysiumd $($upgradeManifest.package.version) after the upgrade reboot.")
    }
    if ($postUpgradeRebootServiceStateOutput -notmatch '"running": true') {
      $failures.Add('The saved procd state does not report a running instance after the post-upgrade reboot.')
    }
    if ($failures.Count -gt 0) {
      throw ("Post-upgrade reboot facts failed:`n- " + ($failures -join "`n- "))
    }
  }

  if ($ValidateRemove) {
    $removeOutput = (& ssh @sshArguments 'apk del elysiumd' 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($removeLogPath, $removeOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'APK did not complete the ordinary elysiumd removal.'
    }

    $removeDeadline = (Get-Date).AddSeconds(15)
    $removeSettled = $false
    do {
      & ssh @sshArguments 'pidof elysiumd >/dev/null 2>&1 && exit 11; awk ''$4 == "0A" && $2 ~ /:2378$/ { found=1 } END { exit found ? 0 : 1 }'' /proc/net/tcp /proc/net/tcp6 && exit 12; wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && exit 13; exit 0' 2>$null
      if ($LASTEXITCODE -eq 0) {
        $removeSettled = $true
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $removeDeadline)
    if (-not $removeSettled) {
      throw 'elysiumd still had a process, listener, or reachable health endpoint after ordinary removal.'
    }

    $removeProbeCommand = @'
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_AFTER_REMOVE=installed || echo PACKAGE_AFTER_REMOVE=missing
test -e /usr/sbin/elysiumd && echo EXECUTABLE_AFTER_REMOVE=present || echo EXECUTABLE_AFTER_REMOVE=absent
test -e /etc/init.d/elysiumd && echo INIT_SCRIPT_AFTER_REMOVE=present || echo INIT_SCRIPT_AFTER_REMOVE=absent
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_REMOVE=present || echo STARTUP_LINK_AFTER_REMOVE=absent
test -e /etc/config/elysiumd && echo CONFIG_AFTER_REMOVE=present || echo CONFIG_AFTER_REMOVE=absent
echo CONFIG_ENABLED_AFTER_REMOVE=$(uci -q get elysiumd.main.enabled)
echo CONFIG_MARKER_AFTER_REMOVE=$(uci -q get elysiumd.main.validation_marker)
pidof elysiumd >/dev/null 2>&1 && echo PROCESS_AFTER_REMOVE=present || echo PROCESS_AFTER_REMOVE=absent
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-after-remove-procd.json
grep -q '"running": true' /tmp/elysiumd-after-remove-procd.json && echo PROCD_RUNNING_AFTER_REMOVE=yes || echo PROCD_RUNNING_AFTER_REMOVE=no
echo LISTEN_ENDPOINTS_AFTER_REMOVE=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_REMOVE=reachable || echo HEALTH_AFTER_REMOVE=unreachable
rm -f /tmp/elysiumd-after-remove-procd.json
'@
    $removeProbeOutput = (& ssh @sshArguments $removeProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The ordinary-removal fact probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($removeProbePath, $removeProbeOutput, [System.Text.UTF8Encoding]::new($false))
    $expectedRemoveFacts = [ordered]@{
      PACKAGE_AFTER_REMOVE = 'missing'
      EXECUTABLE_AFTER_REMOVE = 'absent'
      INIT_SCRIPT_AFTER_REMOVE = 'absent'
      STARTUP_LINK_AFTER_REMOVE = 'absent'
      CONFIG_AFTER_REMOVE = 'present'
      CONFIG_ENABLED_AFTER_REMOVE = '1'
      CONFIG_MARKER_AFTER_REMOVE = 'preserve-r1-to-r2'
      PROCESS_AFTER_REMOVE = 'absent'
      PROCD_RUNNING_AFTER_REMOVE = 'no'
      LISTEN_ENDPOINTS_AFTER_REMOVE = ''
      HEALTH_AFTER_REMOVE = 'unreachable'
    }
    foreach ($fact in $expectedRemoveFacts.GetEnumerator()) {
      if ($removeProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($failures.Count -gt 0) {
      throw ("Ordinary-removal facts failed:`n- " + ($failures -join "`n- "))
    }

    $reinstallCopyOutput = (& scp @scpArguments 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($reinstallCopyLogPath, $reinstallCopyOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'Failed to recopy the validated package before purge validation.'
    }
    $remoteReinstallHash = ((& ssh @sshArguments "sha256sum $guestPackagePath | cut -d' ' -f1" 2>$null) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or $remoteReinstallHash -ne $packageHash) {
      throw "Guest reinstall package SHA-256 mismatch. Expected $packageHash, received '$remoteReinstallHash'."
    }
    $reinstallOutput = (& ssh @sshArguments "apk add --allow-untrusted $guestPackagePath" 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($reinstallLogPath, $reinstallOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'APK did not reinstall elysiumd before purge validation.'
    }
    & ssh @sshArguments '/etc/init.d/elysiumd restart' 2>$null
    if ($LASTEXITCODE -ne 0) {
      throw 'The preserved enabled configuration did not accept restart after reinstall.'
    }
    $reinstallDeadline = (Get-Date).AddSeconds(15)
    do {
      & ssh @sshArguments 'test "$(uci -q get elysiumd.main.validation_marker)" = "preserve-r1-to-r2" && pidof elysiumd >/dev/null 2>&1 && wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz' 2>$null
      if ($LASTEXITCODE -eq 0) {
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $reinstallDeadline)
    if ($LASTEXITCODE -ne 0) {
      throw 'The preserved configuration or healthy service did not return after reinstall.'
    }

    $purgeOutput = (& ssh @sshArguments 'apk del --purge elysiumd' 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($purgeLogPath, $purgeOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'APK did not complete the purged elysiumd removal.'
    }
    Start-Sleep -Seconds 2

    $purgeProbeCommand = @'
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_AFTER_PURGE=installed || echo PACKAGE_AFTER_PURGE=missing
test -e /usr/sbin/elysiumd && echo EXECUTABLE_AFTER_PURGE=present || echo EXECUTABLE_AFTER_PURGE=absent
test -e /etc/init.d/elysiumd && echo INIT_SCRIPT_AFTER_PURGE=present || echo INIT_SCRIPT_AFTER_PURGE=absent
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_PURGE=present || echo STARTUP_LINK_AFTER_PURGE=absent
test -e /etc/config/elysiumd && echo CONFIG_AFTER_PURGE=present || echo CONFIG_AFTER_PURGE=absent
test -z "$(find /etc/config -maxdepth 1 -name 'elysiumd*' -print -quit)" && echo CONFIG_RESIDUE_AFTER_PURGE=absent || echo CONFIG_RESIDUE_AFTER_PURGE=present
test -z "$(find /lib/apk/packages -maxdepth 1 -name 'elysiumd*' -print -quit)" && echo PACKAGE_RESIDUE_AFTER_PURGE=absent || echo PACKAGE_RESIDUE_AFTER_PURGE=present
pidof elysiumd >/dev/null 2>&1 && echo PROCESS_AFTER_PURGE=present || echo PROCESS_AFTER_PURGE=absent
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-after-purge-procd.json
grep -q '"running": true' /tmp/elysiumd-after-purge-procd.json && echo PROCD_RUNNING_AFTER_PURGE=yes || echo PROCD_RUNNING_AFTER_PURGE=no
echo LISTEN_ENDPOINTS_AFTER_PURGE=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_PURGE=reachable || echo HEALTH_AFTER_PURGE=unreachable
rm -f /tmp/elysiumd-after-purge-procd.json /tmp/elysiumd-0.1.0-r1.apk
'@
    $purgeProbeOutput = (& ssh @sshArguments $purgeProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The purge fact probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($purgeProbePath, $purgeProbeOutput, [System.Text.UTF8Encoding]::new($false))
    $expectedPurgeFacts = [ordered]@{
      PACKAGE_AFTER_PURGE = 'missing'
      EXECUTABLE_AFTER_PURGE = 'absent'
      INIT_SCRIPT_AFTER_PURGE = 'absent'
      STARTUP_LINK_AFTER_PURGE = 'absent'
      CONFIG_AFTER_PURGE = 'absent'
      CONFIG_RESIDUE_AFTER_PURGE = 'absent'
      PACKAGE_RESIDUE_AFTER_PURGE = 'absent'
      PROCESS_AFTER_PURGE = 'absent'
      PROCD_RUNNING_AFTER_PURGE = 'no'
      LISTEN_ENDPOINTS_AFTER_PURGE = ''
      HEALTH_AFTER_PURGE = 'unreachable'
    }
    foreach ($fact in $expectedPurgeFacts.GetEnumerator()) {
      if ($purgeProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($failures.Count -gt 0) {
      throw ("Purge facts failed:`n- " + ($failures -join "`n- "))
    }
  }

  if ($ValidateSnapshot) {
    $snapshotFetchOutput = (& ssh @sshArguments 'wget -T 5 -O /tmp/elysiumd-system-snapshot.json http://127.0.0.1:9080/api/v1/system/snapshot' 2>&1) -join "`n"
    $snapshotFetchExitCode = $LASTEXITCODE
    [System.IO.File]::WriteAllText($snapshotFetchLogPath, $snapshotFetchOutput, [System.Text.UTF8Encoding]::new($false))
    if ($snapshotFetchExitCode -ne 0) {
      $directSnapshotOutput = (& ssh @sshArguments 'ELYSIUMD_SOURCE=openwrt /usr/sbin/elysiumd --snapshot' 2>&1) -join "`n"
      [System.IO.File]::WriteAllText($directSnapshotLogPath, $directSnapshotOutput, [System.Text.UTF8Encoding]::new($false))
      & ssh @sshArguments 'rm -f /tmp/elysiumd-system-snapshot.json' 2>$null
      throw "elysiumd did not return a successful system snapshot response. See $snapshotFetchLogPath and $directSnapshotLogPath"
    }
    $snapshotScpArguments = @(
      '-O',
      '-o', 'BatchMode=yes',
      '-o', 'StrictHostKeyChecking=no',
      '-o', "UserKnownHostsFile=$knownHostsPath",
      '-o', 'LogLevel=ERROR',
      '-o', 'ConnectTimeout=5',
      '-P', [string]$ssh.hostPort,
      'root@127.0.0.1:/tmp/elysiumd-system-snapshot.json',
      $snapshotPath
    )
    $snapshotTransferOutput = (& scp @snapshotScpArguments 2>&1) -join "`n"
    $snapshotTransferExitCode = $LASTEXITCODE
    [System.IO.File]::WriteAllText($snapshotTransferLogPath, $snapshotTransferOutput, [System.Text.UTF8Encoding]::new($false))
    & ssh @sshArguments 'rm -f /tmp/elysiumd-system-snapshot.json' 2>$null
    if ($snapshotTransferExitCode -ne 0 -or -not (Test-Path -LiteralPath $snapshotPath -PathType Leaf)) {
      throw 'The successful system snapshot response could not be copied from QEMU through SCP.'
    }

    $contractValidator = Join-Path $PSScriptRoot 'Validate-SystemSnapshot.mjs'
    $contractOutput = (& node $contractValidator $snapshotPath $profile.buildBaseline.release $profile.buildBaseline.kernel 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($contractLogPath, $contractOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw "The frontend SystemSnapshot contract rejected the QEMU response. See $contractLogPath"
    }
  }

  if ($ValidateStop) {
    $stopOutput = (& ssh @sshArguments '/etc/init.d/elysiumd stop' 2>&1) -join "`n"
    [System.IO.File]::WriteAllText($stopLogPath, $stopOutput, [System.Text.UTF8Encoding]::new($false))
    if ($LASTEXITCODE -ne 0) {
      throw 'The elysiumd init script did not accept the stop request.'
    }

    $stopDeadline = (Get-Date).AddSeconds(15)
    $stopped = $false
    $absenceCommand = @'
pidof elysiumd >/dev/null 2>&1 && exit 11
awk '$4 == "0A" && $2 ~ /:2378$/ { found=1 } END { exit found ? 0 : 1 }' /proc/net/tcp /proc/net/tcp6 && exit 12
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && exit 13
exit 0
'@
    do {
      & ssh @sshArguments $absenceCommand 2>$null
      if ($LASTEXITCODE -eq 0) {
        $stopped = $true
        break
      }
      Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $stopDeadline)
    if (-not $stopped) {
      throw 'elysiumd still had a process, listener, or reachable health endpoint 15 seconds after stop.'
    }

    Start-Sleep -Seconds 2
    $stoppedServiceStateOutput = (& ssh @sshArguments $serviceQuery 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'Unable to read the elysiumd procd state after stop.'
    }
    [System.IO.File]::WriteAllText($stoppedServiceStatePath, $stoppedServiceStateOutput, [System.Text.UTF8Encoding]::new($false))

    $stopProbeCommand = @'
echo CONFIG_ENABLED_AFTER_STOP=$(uci -q get elysiumd.main.enabled)
apk info -e elysiumd >/dev/null 2>&1 && echo PACKAGE_AFTER_STOP=installed || echo PACKAGE_AFTER_STOP=missing
test -e /etc/rc.d/S80elysiumd && echo STARTUP_LINK_AFTER_STOP=present || echo STARTUP_LINK_AFTER_STOP=absent
pidof elysiumd >/dev/null 2>&1 && echo PROCESS_AFTER_STOP=present || echo PROCESS_AFTER_STOP=absent
ubus call service list '{"name":"elysiumd"}' >/tmp/elysiumd-procd-after-stop.json
grep -q '"elysiumd"' /tmp/elysiumd-procd-after-stop.json && echo PROCD_ENTRY_AFTER_STOP=present || echo PROCD_ENTRY_AFTER_STOP=absent
grep -q '"running": true' /tmp/elysiumd-procd-after-stop.json && echo PROCD_RUNNING_AFTER_STOP=yes || echo PROCD_RUNNING_AFTER_STOP=no
echo LISTEN_ENDPOINTS_AFTER_STOP=$(awk '$4 == "0A" && $2 ~ /:2378$/ { if (count++) printf ","; printf "%s", $2 } END { print "" }' /proc/net/tcp /proc/net/tcp6)
wget -q -T 2 -O /dev/null http://127.0.0.1:9080/healthz >/dev/null 2>&1 && echo HEALTH_AFTER_STOP=reachable || echo HEALTH_AFTER_STOP=unreachable
rm -f /tmp/elysiumd-procd-after-stop.json
'@
    $stopProbeOutput = (& ssh @sshArguments $stopProbeCommand 2>$null) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw 'The post-stop fact probe failed inside QEMU.'
    }
    [System.IO.File]::WriteAllText($stopProbePath, $stopProbeOutput, [System.Text.UTF8Encoding]::new($false))

    $expectedStopFacts = [ordered]@{
      CONFIG_ENABLED_AFTER_STOP = '1'
      PACKAGE_AFTER_STOP = 'installed'
      STARTUP_LINK_AFTER_STOP = 'present'
      PROCESS_AFTER_STOP = 'absent'
      PROCD_RUNNING_AFTER_STOP = 'no'
      LISTEN_ENDPOINTS_AFTER_STOP = ''
      HEALTH_AFTER_STOP = 'unreachable'
    }
    foreach ($fact in $expectedStopFacts.GetEnumerator()) {
      if ($stopProbeOutput -notmatch ('(?m)^' + [regex]::Escape($fact.Key) + '=' + [regex]::Escape([string]$fact.Value) + '$')) {
        $failures.Add("$($fact.Key) expected '$($fact.Value)'.")
      }
    }
    if ($stoppedServiceStateOutput -match '"running": true') {
      $failures.Add('The saved procd state still reports a running elysiumd instance after stop.')
    }
    if ($failures.Count -gt 0) {
      throw ("Post-stop facts failed:`n- " + ($failures -join "`n- "))
    }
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
    validationId = $validationId
    status = if ($validationError) { 'FAIL' } else { 'PASS' }
    completedAt = (Get-Date).ToString('o')
    package = [ordered]@{
      filename = $packageFile.Name
      bytes = $packageFile.Length
      sha256 = $packageHash
    }
    upgradePackage = if ($ValidateUpgrade) {
      [ordered]@{
        filename = $upgradePackageFile.Name
        bytes = $upgradePackageFile.Length
        sha256 = $upgradePackageHash
        version = $upgradeManifest.package.version
        testOnly = $true
      }
    } else {
      $null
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
    expectedRuntime = [ordered]@{
      procdManaged = $true
      listenAddress = '127.0.0.1:9080'
      lanEndpointReachable = $false
      source = 'openwrt'
      readOnly = $true
      stopped = if ($ValidateStop) { $true } else { $null }
      configurationRemainsEnabledAfterStop = if ($ValidateStop) { $true } else { $null }
      rebootValidated = if ($ValidateReboot) { $true } else { $null }
      defaultDisabledAfterReboot = if ($ValidateReboot) { $true } else { $null }
      explicitlyEnabledAfterReboot = if ($ValidateReboot) { $true } else { $null }
      upgradeValidated = if ($ValidateUpgrade) { -not [bool]$validationError } else { $null }
      configurationPreservedAfterUpgrade = if ($ValidateUpgrade) { -not [bool]$validationError } else { $null }
      enabledServiceHealthyAfterUpgrade = if ($ValidateUpgrade) { -not [bool]$validationError } else { $null }
      enabledServiceHealthyAfterUpgradeReboot = if ($ValidateUpgrade) { -not [bool]$validationError } else { $null }
      immediateUpgradeProcessReplacement = if ($ValidateUpgrade) { $immediateUpgradeProcessReplacement } else { $null }
      newExecutableActiveAfterUpgradeReboot = if ($ValidateUpgrade) { -not [bool]$validationError } else { $null }
      removalValidated = if ($ValidateRemove) { -not [bool]$validationError } else { $null }
      ordinaryRemovalPreservesUserConfiguration = if ($ValidateRemove) { -not [bool]$validationError } else { $null }
      purgeRemovesUserConfiguration = if ($ValidateRemove) { -not [bool]$validationError } else { $null }
      noProcessOrListenerAfterRemoval = if ($ValidateRemove) { -not [bool]$validationError } else { $null }
    }
    bootIdentifiers = if ($ValidateReboot) {
      [ordered]@{
        initial = $initialBootId
        afterDefaultDisabledReboot = $defaultRebootBootId
        afterExplicitlyEnabledReboot = $enabledRebootBootId
      }
    } elseif ($ValidateUpgrade) {
      [ordered]@{
        initial = $initialBootId
        afterUpgradeReboot = $postUpgradeRebootBootId
      }
    } else {
      $null
    }
    evidence = [ordered]@{
      serialLog = $serialLogPath
      qemuErrorLog = $qemuErrorPath
      copyLog = $copyLogPath
      installLog = $installLogPath
      startLog = $startLogPath
      procdState = $serviceStatePath
      probe = $probePath
      systemSnapshot = if ($ValidateSnapshot) { $snapshotPath } else { $null }
      snapshotFetch = if ($ValidateSnapshot) { $snapshotFetchLogPath } else { $null }
      snapshotTransfer = if ($ValidateSnapshot) { $snapshotTransferLogPath } else { $null }
      directSnapshot = if ($ValidateSnapshot) { $directSnapshotLogPath } else { $null }
      contractValidation = if ($ValidateSnapshot) { $contractLogPath } else { $null }
      stopLog = if ($ValidateStop) { $stopLogPath } else { $null }
      procdStateAfterStop = if ($ValidateStop) { $stoppedServiceStatePath } else { $null }
      stopProbe = if ($ValidateStop) { $stopProbePath } else { $null }
      defaultDisabledAfterReboot = if ($ValidateReboot) { $defaultRebootProbePath } else { $null }
      procdStateAfterEnabledReboot = if ($ValidateReboot) { $enabledRebootServiceStatePath } else { $null }
      explicitlyEnabledAfterReboot = if ($ValidateReboot) { $enabledRebootProbePath } else { $null }
      upgradeCopy = if ($ValidateUpgrade) { $upgradeCopyLogPath } else { $null }
      apkUpgrade = if ($ValidateUpgrade) { $upgradeLogPath } else { $null }
      preUpgradeState = if ($ValidateUpgrade) { $preUpgradeStatePath } else { $null }
      postUpgradeProbe = if ($ValidateUpgrade) { $postUpgradeProbePath } else { $null }
      postUpgradeRebootProbe = if ($ValidateUpgrade) { $postUpgradeRebootProbePath } else { $null }
      procdStateAfterUpgradeReboot = if ($ValidateUpgrade) { $postUpgradeRebootServiceStatePath } else { $null }
      ordinaryRemoval = if ($ValidateRemove) { $removeLogPath } else { $null }
      ordinaryRemovalProbe = if ($ValidateRemove) { $removeProbePath } else { $null }
      reinstallCopy = if ($ValidateRemove) { $reinstallCopyLogPath } else { $null }
      reinstall = if ($ValidateRemove) { $reinstallLogPath } else { $null }
      purge = if ($ValidateRemove) { $purgeLogPath } else { $null }
      purgeProbe = if ($ValidateRemove) { $purgeProbePath } else { $null }
    }
    failure = $validationError
  }
  [System.IO.File]::WriteAllText($resultPath, ($result | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
}

if ($validationError) {
  throw "$validationId failed: $validationError Evidence: $resultPath"
}

[pscustomobject]@{
  Validation = $validationId
  Package = $packageFile.Name
  ProcdManaged = $true
  ListenAddress = '127.0.0.1:9080'
  LanEndpointReachable = $false
  HealthEndpoint = if ($ValidateStop) { 'unreachable after stop' } elseif ($ValidateRemove) { 'unreachable after removal and purge' } else { 'reachable' }
  SnapshotContract = if ($ValidateSnapshot) { 'validated' } else { 'not requested' }
  ServiceStopped = if ($ValidateStop) { $true } else { 'not requested' }
  RebootValidation = if ($ValidateReboot) { 'default-disabled and explicitly-enabled states validated' } else { 'not requested' }
  UpgradeValidation = if ($ValidateUpgrade) { 'r1-to-r2 configuration and enabled-service continuity validated across reboot' } else { 'not requested' }
  RemoveValidation = if ($ValidateRemove) { 'ordinary removal preserves user configuration; purge removes package and configuration residue' } else { 'not requested' }
  BaseImageUnmodified = $true
  Evidence = $resultPath
  Result = 'PASS'
}
