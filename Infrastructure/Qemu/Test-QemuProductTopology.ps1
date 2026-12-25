[CmdletBinding()]
param(
  [string]$ConfigurationPath
)

$ErrorActionPreference = 'Stop'
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'product-network-topology.json'
}
$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$configurationDirectory = Split-Path -Parent $resolvedConfigurationPath
$policyPath = [System.IO.Path]::GetFullPath((Join-Path $configurationDirectory $configuration.productPolicy))
$policy = Get-Content -LiteralPath $policyPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$failures = [System.Collections.Generic.List[string]]::new()

if ($configuration.schemaVersion -ne 1) {
  $failures.Add('Product QEMU topology schemaVersion must be 1.')
}
if ($policy.supportedPortCount.maximum -ne $null) {
  $failures.Add('The product runtime policy must not define a maximum port count.')
}
$validationRangeMatches =
  $configuration.validatedPortRange.minimum -eq $policy.supportedPortCount.validationRange.minimum -and
  $configuration.validatedPortRange.maximum -eq $policy.supportedPortCount.validationRange.maximum -and
  $configuration.validatedPortRange.step -eq $policy.supportedPortCount.validationRange.step
if (-not $validationRangeMatches) {
  $failures.Add('The QEMU validation range must exactly match the product policy.')
}
$localManagementIsSafe =
  -not $configuration.localManagement.enabledByDefault -and
  $configuration.localManagement.bindAddress -eq '127.0.0.1' -and
  $configuration.localManagement.networkIndex -eq 0
if (-not $localManagementIsSafe) {
  $failures.Add('Local management must default off and remain bound to loopback on port index 0.')
}

$generatorPath = Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1'
$validatedCounts = [System.Collections.Generic.List[int]]::new()
foreach ($portCount in $policy.supportedPortCount.validationSamples) {
  $topology = & $generatorPath -PortCount $portCount -ConfigurationPath $resolvedConfigurationPath
  $networks = @($topology.Networks)
  if ($topology.PortCount -ne $portCount -or $networks.Count -ne $portCount) {
    $failures.Add("$portCount-port topology returned an incorrect network count.")
    continue
  }
  if (-not $topology.Isolated -or -not $topology.TemporarySnapshotRequired) {
    $failures.Add("$portCount-port topology did not preserve isolation and temporary snapshot requirements.")
  }
  if (@($topology.QemuArguments).Count -ne $portCount * 4) {
    $failures.Add("$portCount-port topology returned an incomplete QEMU argument list.")
  }
  $identitiesAreUnique =
    @($networks.Id | Sort-Object -Unique).Count -eq $portCount -and
    @($networks.Ipv4Network | Sort-Object -Unique).Count -eq $portCount -and
    @($networks.Mac | Sort-Object -Unique).Count -eq $portCount
  if (-not $identitiesAreUnique) {
    $failures.Add("$portCount-port topology contains duplicate network IDs, subnets, or MAC addresses.")
  }
  foreach ($network in $networks) {
    $networkIsIsolated =
      $network.Backend -eq 'user' -and
      $network.Restrict -and
      $network.NetdevArgument -match '^user,id=product\d+,restrict=on,' -and
      $network.NetdevArgument -notmatch 'hostfwd|tap|bridge|socket|vhost' -and
      -not $network.HasManagementForwarding
    if (-not $networkIsIsolated) {
      $failures.Add("$portCount-port topology network $($network.Index) escaped the default isolation boundary.")
    }
    if ($network.ExpectedKernelName -ne "eth$($network.Index)") {
      $failures.Add("$portCount-port topology network $($network.Index) has an unexpected kernel order.")
    }
    $expectedRole = if ($network.Index -eq 0) { 'WAN' } else { 'LAN' }
    if ($network.DefaultRole -ne $expectedRole) {
      $failures.Add("$portCount-port topology network $($network.Index) has an incorrect default role.")
    }
  }
  $validatedCounts.Add($portCount)
}

$managementTopology = & $generatorPath -PortCount 10 -ConfigurationPath $resolvedConfigurationPath -EnableLocalManagement
$managementNetworks = @($managementTopology.Networks | Where-Object HasManagementForwarding)
$managementIsLoopbackOnly =
  $managementNetworks.Count -eq 1 -and
  $managementNetworks[0].Index -eq 0 -and
  $managementNetworks[0].NetdevArgument -match 'hostfwd=tcp:127\.0\.0\.1:'
if (-not $managementIsLoopbackOnly) {
  $failures.Add('Explicit local management must create exactly one loopback-only forwarding on port index 0.')
}

if ($failures.Count -gt 0) {
  throw ("QEMU product topology validation failed:`n- " + ($failures -join "`n- "))
}

[pscustomobject]@{
  Configuration = $resolvedConfigurationPath
  ProductPolicy = $policyPath
  ValidatedPortCounts = @($validatedCounts) -join ','
  RuntimePortMaximum = $null
  DefaultNetworksRestricted = $true
  LocalManagementLoopbackOnly = $true
  TemporarySnapshotRequired = $true
  Result = 'PASS'
}
