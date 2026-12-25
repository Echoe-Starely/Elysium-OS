[CmdletBinding()]
param(
  [ValidateRange(1, 10)]
  [int]$PortCount,
  [string]$ConfigurationPath,
  [switch]$EnableLocalManagement,
  [ValidateRange(1024, 65535)]
  [int]$ManagementHostPort
)

$ErrorActionPreference = 'Stop'
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'product-network-topology.json'
}
$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop

if ($PortCount -lt $configuration.validatedPortRange.minimum -or $PortCount -gt $configuration.validatedPortRange.maximum) {
  throw "PortCount must remain inside the formal QEMU validation range."
}
if ($configuration.network.backend -ne 'user' -or -not $configuration.network.restrict) {
  throw 'Refusing to generate a product topology without the restricted QEMU user network backend.'
}
if ($configuration.localManagement.enabledByDefault) {
  throw 'Local management forwarding must remain disabled by default.'
}
if (-not $ManagementHostPort) {
  $ManagementHostPort = $configuration.localManagement.hostPort
}

$networks = [System.Collections.Generic.List[object]]::new()
$arguments = [System.Collections.Generic.List[string]]::new()
for ($index = 0; $index -lt $PortCount; $index++) {
  $id = "product$index"
  $ipv4Network = if ($index -eq 0) {
    $configuration.network.firstIpv4Network
  } else {
    "$($configuration.network.additionalIpv4Prefix).$index.0/24"
  }
  $hostAddress = if ($index -eq 0) {
    $configuration.network.firstHostAddress
  } else {
    "$($configuration.network.additionalIpv4Prefix).$index.2"
  }
  $mac = "$($configuration.network.macPrefix):$('{0:x2}' -f ($index + 1))"
  $netdev = "user,id=$id,restrict=on,net=$ipv4Network,host=$hostAddress"
  $hasManagementForwarding = $EnableLocalManagement -and $index -eq $configuration.localManagement.networkIndex
  if ($hasManagementForwarding) {
    $management = $configuration.localManagement
    if ($management.bindAddress -ne '127.0.0.1') {
      throw 'Local management forwarding must bind only to 127.0.0.1.'
    }
    $netdev += ",hostfwd=tcp:$($management.bindAddress):$ManagementHostPort-$($management.guestAddress):$($management.guestPort)"
  }

  $device = "$($configuration.network.model),netdev=$id,mac=$mac"
  $arguments.Add('-netdev')
  $arguments.Add($netdev)
  $arguments.Add('-device')
  $arguments.Add($device)
  $networks.Add([pscustomobject]@{
    Index = $index
    ExpectedKernelName = "eth$index"
    DefaultRole = if ($index -eq 0) { 'WAN' } else { 'LAN' }
    Id = $id
    Backend = $configuration.network.backend
    Restrict = [bool]$configuration.network.restrict
    Ipv4Network = $ipv4Network
    HostAddress = $hostAddress
    Model = $configuration.network.model
    Mac = $mac
    HasManagementForwarding = $hasManagementForwarding
    NetdevArgument = $netdev
    DeviceArgument = $device
  })
}

[pscustomobject]@{
  SchemaVersion = $configuration.schemaVersion
  PortCount = $PortCount
  Isolated = $true
  TemporarySnapshotRequired = $true
  Networks = @($networks)
  QemuArguments = @($arguments)
}
