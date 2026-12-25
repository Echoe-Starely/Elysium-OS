[CmdletBinding()]
param(
  [string]$ConfigurationPath,
  [string]$ImagePath,
  [string]$EvidenceDirectory
)

$ErrorActionPreference = 'Stop'
$validationId = 'BASE-IMMUTABLE-002'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
if (-not $ConfigurationPath) {
  $ConfigurationPath = Join-Path $PSScriptRoot 'm0-n5105.json'
}
if (-not $EvidenceDirectory) {
  $EvidenceDirectory = Join-Path $projectRoot '.tmp\qemu\evidence'
}

$resolvedConfigurationPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigurationPath)
$resolvedEvidenceDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidenceDirectory)
$configuration = Get-Content -LiteralPath $resolvedConfigurationPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$profilePath = [System.IO.Path]::GetFullPath((Join-Path (Split-Path -Parent $resolvedConfigurationPath) $configuration.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.($configuration.disk.artifact)
if (-not $ImagePath) {
  $imageFilename = $artifact.filename -replace '\.gz$', ''
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$imageFilename"
}
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)

if ($configuration.disk.writeMode -ne 'temporary-snapshot') {
  throw 'The lifecycle evidence is only valid for the frozen temporary-snapshot disk policy.'
}
if (@($configuration.networks | Where-Object { -not $_.restrict }).Count -ne 0) {
  throw 'The lifecycle evidence is only valid for restricted QEMU networks.'
}
if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
  throw "Prepared OpenWrt image not found: $resolvedImagePath"
}
if (-not (Test-Path -LiteralPath $resolvedEvidenceDirectory -PathType Container)) {
  throw "QEMU evidence directory not found: $resolvedEvidenceDirectory"
}

$requiredValidationIds = @(
  'PKG-INSTALL-001',
  'PKG-START-001',
  'API-SNAPSHOT-001',
  'PKG-STOP-001',
  'PKG-REBOOT-001',
  'PKG-UPGRADE-001',
  'PKG-REMOVE-001'
)
$records = [System.Collections.Generic.List[object]]::new()
$violations = [System.Collections.Generic.List[string]]::new()

foreach ($resultFile in Get-ChildItem -LiteralPath $resolvedEvidenceDirectory -Filter '*-result.json' -File) {
  try {
    $result = Get-Content -LiteralPath $resultFile.FullName -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
  } catch {
    $violations.Add("Unreadable result JSON: $($resultFile.FullName)")
    continue
  }
  if ($requiredValidationIds -notcontains $result.validationId) {
    continue
  }

  $before = [string]$result.isolation.baseImageHashBefore
  $after = [string]$result.isolation.baseImageHashAfter
  $records.Add([pscustomobject]@{
    validationId = [string]$result.validationId
    status = [string]$result.status
    completedAt = [string]$result.completedAt
    path = $resultFile.FullName
    temporaryDiskSnapshot = [bool]$result.isolation.temporaryDiskSnapshot
    restrictedNetworks = [bool]$result.isolation.restrictedNetworks
    baseImageHashBefore = $before
    baseImageHashAfter = $after
    baseImageUnmodified = [bool]$result.isolation.baseImageUnmodified
  })

  if (-not $result.isolation.temporaryDiskSnapshot) {
    $violations.Add("$($resultFile.Name) did not use a temporary disk snapshot.")
  }
  if (-not $result.isolation.restrictedNetworks) {
    $violations.Add("$($resultFile.Name) did not use restricted networks.")
  }
  if (-not $result.isolation.baseImageUnmodified -or -not $before -or $before -ne $after) {
    $violations.Add("$($resultFile.Name) did not preserve one identical base-image hash.")
  }
}

if ($records.Count -eq 0) {
  $violations.Add('No package lifecycle result records were found.')
}

$requiredPassEvidence = [ordered]@{}
foreach ($requiredId in $requiredValidationIds) {
  $latestPass = $records |
    Where-Object { $_.validationId -eq $requiredId -and $_.status -eq 'PASS' } |
    Sort-Object completedAt |
    Select-Object -Last 1
  if (-not $latestPass) {
    $violations.Add("No passing evidence exists for $requiredId.")
    continue
  }
  $requiredPassEvidence[$requiredId] = $latestPass.path
}

$referenceHash = ($records | Where-Object { $_.baseImageHashBefore } | Select-Object -First 1).baseImageHashBefore
foreach ($record in $records) {
  if ($referenceHash -and ($record.baseImageHashBefore -ne $referenceHash -or $record.baseImageHashAfter -ne $referenceHash)) {
    $violations.Add("$([System.IO.Path]::GetFileName($record.path)) refers to a different prepared base image.")
  }
}
$currentImageHash = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if (-not $referenceHash -or $currentImageHash -ne $referenceHash) {
  $violations.Add("Current prepared image hash '$currentImageHash' differs from lifecycle evidence '$referenceHash'.")
}

$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$resultPath = Join-Path $resolvedEvidenceDirectory "base-immutable-002-$timestamp-result.json"
$resultDocument = [ordered]@{
  validationId = $validationId
  status = if ($violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
  completedAt = (Get-Date).ToString('o')
  openwrt = [ordered]@{
    release = $profile.buildBaseline.release
    revision = $profile.buildBaseline.revision
    kernel = $profile.buildBaseline.kernel
    artifact = $artifact.filename
  }
  isolationPolicy = [ordered]@{
    diskWriteMode = $configuration.disk.writeMode
    restrictedNetworks = $true
    realDeviceChanged = $false
  }
  baseImage = [ordered]@{
    path = $resolvedImagePath
    sha256 = $currentImageHash
    lifecycleReferenceSha256 = $referenceHash
    allRecordedRunsUnmodified = ($violations.Count -eq 0)
  }
  requiredPassEvidence = $requiredPassEvidence
  inspectedRunCount = $records.Count
  inspectedRuns = @($records)
  violations = @($violations)
}
[System.IO.File]::WriteAllText($resultPath, ($resultDocument | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))

if ($violations.Count -gt 0) {
  throw "$validationId failed:`n- $($violations -join "`n- ")`nEvidence: $resultPath"
}

[pscustomobject]@{
  Validation = $validationId
  RequiredPasses = $requiredPassEvidence.Count
  InspectedRuns = $records.Count
  BaseImageSha256 = $currentImageHash
  BaseImageUnmodified = $true
  RealDeviceChanged = $false
  Evidence = $resultPath
  Result = 'PASS'
}
