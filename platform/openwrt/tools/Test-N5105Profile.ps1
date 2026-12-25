[CmdletBinding()]
param(
  [string]$ProfilePath,
  [string]$NetworkPolicyPath,
  [string]$EvidencePath
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $ProfilePath) {
  $ProfilePath = Join-Path $projectRoot 'platform\openwrt\profiles\n5105\profile.json'
}
if (-not $EvidencePath) {
  $EvidencePath = Join-Path $projectRoot '.tmp\device-baselines\n5105-readonly-baseline.txt'
}
if (-not $NetworkPolicyPath) {
  $NetworkPolicyPath = Join-Path $projectRoot 'platform\openwrt\profiles\network-port-policy.json'
}

$resolvedProfilePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ProfilePath)
$resolvedEvidencePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidencePath)
$resolvedNetworkPolicyPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($NetworkPolicyPath)
if (-not (Test-Path -LiteralPath $resolvedProfilePath -PathType Leaf)) {
  throw "N5105 profile not found: $resolvedProfilePath"
}
if (-not (Test-Path -LiteralPath $resolvedNetworkPolicyPath -PathType Leaf)) {
  throw "Network port policy not found: $resolvedNetworkPolicyPath"
}

$profile = Get-Content -LiteralPath $resolvedProfilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$networkPolicy = Get-Content -LiteralPath $resolvedNetworkPolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$failures = [System.Collections.Generic.List[string]]::new()
function Assert-Equal {
  param($Actual, $Expected, [string]$Label)
  if ($Actual -ne $Expected) {
    $failures.Add("$Label expected '$Expected' but found '$Actual'.")
  }
}
function Assert-Sha256 {
  param([string]$Value, [string]$Label)
  if ($Value -notmatch '^[0-9a-f]{64}$') {
    $failures.Add("$Label is not a lowercase SHA-256 value.")
  }
}

Assert-Equal $profile.schemaVersion 2 'schemaVersion'
Assert-Equal $profile.status 'm0-frozen' 'status'
Assert-Equal $profile.buildBaseline.release '25.12.5' 'build baseline release'
Assert-Equal $profile.buildBaseline.target 'x86/64' 'build baseline target'
Assert-Equal $profile.buildBaseline.packageManager 'apk' 'build baseline package manager'
Assert-Equal $profile.observedCompatibilityBaseline.release '25.12-SNAPSHOT' 'observed release'
Assert-Equal $profile.observedCompatibilityBaseline.packageManager 'opkg' 'observed package manager'
Assert-Equal $profile.observedCompatibilityBaseline.ethernet.count 4 'observed Ethernet port count'
Assert-Equal $profile.observedCompatibilityBaseline.ethernet.pciId '8086:15f3' 'observed Ethernet PCI ID'
Assert-Equal $profile.observedCompatibilityBaseline.ethernet.driver 'igc' 'observed Ethernet driver'
Assert-Equal $profile.observedCompatibilityBaseline.bootMode.confidence 'inferred' 'boot mode confidence'
Assert-Equal $profile.networkCompatibility.policy '../network-port-policy.json' 'network port policy reference'
Assert-Equal $profile.networkCompatibility.currentDevicePortCount 4 'current device port count'
Assert-Equal $profile.networkCompatibility.ownerConfirmedCurrentRoles.wanKernelName 'eth0' 'owner-confirmed current WAN name'
Assert-Equal (@($profile.networkCompatibility.ownerConfirmedCurrentRoles.lanKernelNames) -join ',') 'eth1,eth2,eth3' 'owner-confirmed current LAN names'
Assert-Equal $profile.networkCompatibility.ownerConfirmedCurrentRoles.physicalIdentityStatus 'verified-read-only-2026-09-08' 'physical identity status'
$physicalPorts = @($profile.networkCompatibility.ownerConfirmedCurrentRoles.physicalPorts)
Assert-Equal $physicalPorts.Count 4 'verified physical port mapping count'
Assert-Equal (($physicalPorts | ForEach-Object { "$($_.kernelName)=$($_.pciAddress):$($_.role)" }) -join ',') 'eth0=0000:02:00.0:wan,eth1=0000:03:00.0:lan,eth2=0000:04:00.0:lan,eth3=0000:05:00.0:lan' 'verified physical port role mapping'
foreach ($physicalPort in $physicalPorts) {
  Assert-Equal $physicalPort.vendorId '0x8086' "$($physicalPort.kernelName) vendor ID"
  Assert-Equal $physicalPort.deviceId '0x15f3' "$($physicalPort.kernelName) device ID"
  Assert-Equal $physicalPort.driver 'igc' "$($physicalPort.kernelName) driver"
}

Assert-Equal $networkPolicy.schemaVersion 3 'network policy schemaVersion'
Assert-Equal $networkPolicy.supportedPortCount.discoveryMinimum 1 'minimum discoverable Ethernet port count'
Assert-Equal $networkPolicy.supportedPortCount.operationMinimum 1 'minimum operational Ethernet port count'
Assert-Equal $networkPolicy.supportedPortCount.maximum $null 'maximum supported Ethernet port count'
Assert-Equal $networkPolicy.supportedPortCount.validationRange.minimum 1 'network validation range minimum'
Assert-Equal $networkPolicy.supportedPortCount.validationRange.maximum 10 'network validation range maximum'
Assert-Equal $networkPolicy.supportedPortCount.validationRange.step 1 'network validation range step'
Assert-Equal (@($networkPolicy.supportedPortCount.validationSamples) -join ',') ((1..10) -join ',') 'network validation port counts'
Assert-Equal $networkPolicy.discovery.kernelInterfaceNameIsStableIdentity $false 'kernel interface name stability'
Assert-Equal $networkPolicy.discovery.collectMacAddresses $false 'MAC collection policy'
Assert-Equal $networkPolicy.roleModel.wan.minimum 1 'minimum WAN role count'
Assert-Equal $networkPolicy.roleModel.lan.minimum 0 'minimum LAN role count for single-port operation'
Assert-Equal $networkPolicy.assignment.freshKnownDevice 'apply-device-profile-by-stable-hardware-identity' 'known-device assignment policy'
Assert-Equal $networkPolicy.assignment.freshGenericInstallation 'auto-assign-kernel-eth0-as-wan-and-all-remaining-physical-ports-as-lan' 'generic automatic assignment policy'
Assert-Equal $networkPolicy.assignment.singlePortInstallation 'allow-full-system-operation-with-the-only-physical-port-as-wan-and-no-physical-lan' 'single-port installation policy'
Assert-Equal $networkPolicy.assignment.freshGenericFallbackWhenEth0IsAbsent 'auto-assign-first-stable-ordered-physical-port-as-wan' 'generic automatic assignment fallback'
Assert-Equal $networkPolicy.assignment.kernelInterfacePresentationOrder 'natural-numeric-eth-name-then-stable-hardware-order' 'kernel interface presentation order'
Assert-Equal $networkPolicy.assignment.expectedContinuousKernelNamesWhenAvailable 'eth0-through-ethN' 'expected continuous kernel interface names'
Assert-Equal $networkPolicy.assignment.nonContinuousKernelNames 'preserve-live-kernel-name-and-map-to-continuous-product-port-order' 'non-continuous kernel interface handling'
Assert-Equal (@($networkPolicy.assignment.persistFirstAssignmentBy) -join ',') 'devicePath,pciAddress,vendorId,deviceId' 'first assignment persistence identity'
Assert-Equal $networkPolicy.assignment.remainingDetectedPorts 'auto-assign-as-one-lan-group' 'remaining port assignment policy'
Assert-Equal $networkPolicy.assignment.newlyDetectedPortsAfterSetup 'unassigned-until-user-confirms' 'new port assignment policy'
Assert-Equal $networkPolicy.assignment.userRoleAssignment.enabled $true 'manual role assignment availability'
Assert-Equal (@($networkPolicy.assignment.userRoleAssignment.assignableRoles) -join ',') 'wan,lan,unassigned' 'manual assignable roles'
Assert-Equal $networkPolicy.assignment.userRoleAssignment.wanCandidates 'any-detected-physical-port' 'manual WAN candidates'
Assert-Equal $networkPolicy.assignment.userRoleAssignment.minimumActiveWanCount 1 'minimum active WAN count'
Assert-Equal $networkPolicy.assignment.userRoleAssignment.applyMode 'atomic' 'manual role assignment transaction mode'
Assert-Equal $networkPolicy.assignment.userRoleAssignment.persistByStableHardwareIdentity $true 'manual role assignment persistence identity'

$artifacts = @($profile.buildBaseline.artifacts.qemuSmoke, $profile.buildBaseline.artifacts.productLayoutReference, $profile.buildBaseline.artifacts.imageBuilder, $profile.buildBaseline.artifacts.sdk)
foreach ($artifact in $artifacts) {
  Assert-Sha256 $artifact.sha256 $artifact.filename
}
if ($profile.buildBaseline.source -notmatch '^https://downloads\.openwrt\.org/releases/25\.12\.5/targets/x86/64/$') {
  $failures.Add('Build baseline source is not the pinned official OpenWrt x86/64 release directory.')
}

$evidenceChecked = Test-Path -LiteralPath $resolvedEvidencePath -PathType Leaf
if ($evidenceChecked) {
  $evidence = Get-Content -LiteralPath $resolvedEvidencePath -Raw -Encoding UTF8
  $evidencePatterns = [ordered]@{
    'collector schema v2' = '(?m)^schema=elysium-device-baseline-v2\r?$'
    'model' = '"model"\s*:\s*"Techvision TVI7309X"'
    'kernel' = '"kernel"\s*:\s*"6\.12\.79"'
    'target' = '"target"\s*:\s*"x86/64"'
    'package manager' = '(?m)^opkg - '
    'Ethernet controller' = '8086:15f3'
    'Ethernet driver' = 'Kernel driver in use: igc'
    'eth0 physical WAN identity' = '(?m)^interface=eth0 .*pci_address=0000:02:00\.0 .*vendor_id=0x8086 device_id=0x15f3 driver=igc\r?$'
    'eth1 physical LAN identity' = '(?m)^interface=eth1 .*pci_address=0000:03:00\.0 .*vendor_id=0x8086 device_id=0x15f3 driver=igc\r?$'
    'eth2 physical LAN identity' = '(?m)^interface=eth2 .*pci_address=0000:04:00\.0 .*vendor_id=0x8086 device_id=0x15f3 driver=igc\r?$'
    'eth3 physical LAN identity' = '(?m)^interface=eth3 .*pci_address=0000:05:00\.0 .*vendor_id=0x8086 device_id=0x15f3 driver=igc\r?$'
    'collector completion' = '===== collector complete ====='
  }
  foreach ($entry in $evidencePatterns.GetEnumerator()) {
    if ($evidence -notmatch $entry.Value) {
      $failures.Add("Evidence does not confirm $($entry.Key).")
    }
  }
}

if ($failures.Count -gt 0) {
  throw ("N5105 profile validation failed:`n- " + ($failures -join "`n- "))
}

[pscustomobject]@{
  Profile = $profile.id
  BuildBaseline = "$($profile.buildBaseline.distribution) $($profile.buildBaseline.release)"
  PackageManager = $profile.buildBaseline.packageManager
  ObservedCompatibility = "$($profile.observedCompatibilityBaseline.distribution) $($profile.observedCompatibilityBaseline.release)"
  EvidenceChecked = $evidenceChecked
  Result = 'PASS'
}
