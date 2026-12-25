[CmdletBinding()]
param(
  [string]$ConfigurationPath,
  [string]$RuntimePath,
  [switch]$RequireRuntime
)

$ErrorActionPreference = 'Stop'
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
if (-not (Test-Path -LiteralPath $resolvedConfigurationPath -PathType Leaf)) {
  throw "QEMU configuration not found: $resolvedConfigurationPath"
}

$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$configurationDirectory = Split-Path -Parent $resolvedConfigurationPath
$profilePath = [System.IO.Path]::GetFullPath((Join-Path $configurationDirectory $configuration.profile))
$failures = [System.Collections.Generic.List[string]]::new()

if (-not (Test-Path -LiteralPath $profilePath -PathType Leaf)) {
  $failures.Add("Referenced profile does not exist: $profilePath")
}
if ($configuration.schemaVersion -ne 1) {
  $failures.Add('schemaVersion must be 1.')
}
if ($configuration.machine -ne 'q35') {
  $failures.Add('M0 x86-64 machine must be q35.')
}
if ($configuration.firmware.mode -ne 'uefi' -or -not $configuration.firmware.codeReadOnly) {
  $failures.Add('UEFI firmware code must be configured read-only.')
}
if ($configuration.disk.writeMode -ne 'temporary-snapshot') {
  $failures.Add('The base image must use a temporary snapshot write layer by default.')
}

$networks = @($configuration.networks)
if ($networks.Count -ne 2) {
  $failures.Add('Exactly two virtual networks are required.')
}
$roles = @($networks | ForEach-Object { $_.role })
if (@($roles | Sort-Object -Unique).Count -ne 2 -or $roles -notcontains 'wan' -or $roles -notcontains 'lan') {
  $failures.Add('The virtual networks must contain one WAN and one LAN role.')
}
if ($networks.Count -eq 2 -and ($networks[0].role -ne 'lan' -or $networks[1].role -ne 'wan')) {
  $failures.Add('Generic OpenWrt x86 requires the first NIC to be LAN (eth0) and the second NIC to be WAN (eth1).')
}
foreach ($network in $networks) {
  if ($network.backend -ne 'user') {
    $failures.Add("$($network.role) uses '$($network.backend)' instead of the isolated user backend.")
  }
  if (-not $network.restrict) {
    $failures.Add("$($network.role) must set restrict=true.")
  }
  if (@($network.hostForwardings).Count -ne 0) {
    $failures.Add("$($network.role) must not enable host forwarding by default.")
  }
}
if (@($networks.ipv4Network | Sort-Object -Unique).Count -ne $networks.Count) {
  $failures.Add('Each virtual NIC must use a distinct IPv4 network.')
}
if (@($networks.mac | Sort-Object -Unique).Count -ne $networks.Count) {
  $failures.Add('Each virtual NIC must use a distinct MAC address.')
}
if ($networks.Count -eq 2 -and $networks[0].ipv4Network -ne '192.168.1.0/24') {
  $failures.Add('The isolated LAN backend must match the generic OpenWrt 192.168.1.0/24 default for local validation.')
}
if ($networks.Count -eq 2 -and $networks[0].hostAddress -ne '192.168.1.2') {
  $failures.Add('The isolated LAN host endpoint must be 192.168.1.2.')
}
if ($configuration.optionalLocalSsh.enabledByDefault -or $configuration.optionalLocalSsh.bindAddress -ne '127.0.0.1') {
  $failures.Add('Optional SSH access must default off and bind only to loopback when explicitly enabled.')
}
if ($configuration.optionalLocalSsh.guestAddress -ne '192.168.1.1') {
  $failures.Add('Optional SSH must target the generic OpenWrt LAN address 192.168.1.1.')
}

$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
if ($RequireRuntime -and -not $runtime) {
  $failures.Add('QEMU runtime is required but qemu-system-x86_64.exe is unavailable.')
} elseif ($RequireRuntime -and -not $runtime.Firmware) {
  $failures.Add('QEMU runtime is present but the x86-64 UEFI firmware code file is unavailable.')
}
if ($failures.Count -gt 0) {
  throw ("QEMU baseline validation failed:`n- " + ($failures -join "`n- "))
}

[pscustomobject]@{
  Configuration = $resolvedConfigurationPath
  Profile = $profilePath
  Networks = $networks.Count
  IsolatedByDefault = $true
  RuntimeAvailable = [bool]$runtime
  RuntimePath = if ($runtime) { $runtime.Directory } else { $null }
  Result = 'PASS'
}
