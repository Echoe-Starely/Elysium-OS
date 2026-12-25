[CmdletBinding()]
param(
  [switch]$Download,
  [string]$ArchivePath
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$profilePath = Join-Path $projectRoot 'platform\openwrt\profiles\n5105\profile.json'
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.sdk

if (-not $ArchivePath) {
  $ArchivePath = Join-Path $projectRoot ".tmp\openwrt-sdk\downloads\$($artifact.filename)"
}

$resolvedArchivePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchivePath)
$artifactUrl = [Uri]::new([Uri]$profile.buildBaseline.source, $artifact.filename).AbsoluteUri

if (-not (Test-Path -LiteralPath $resolvedArchivePath -PathType Leaf)) {
  if (-not $Download) {
    throw "Pinned OpenWrt SDK is not present. Run again with -Download or place it at: $resolvedArchivePath"
  }

  $archiveDirectory = Split-Path -Parent $resolvedArchivePath
  New-Item -ItemType Directory -Path $archiveDirectory -Force | Out-Null
  $partialPath = "$resolvedArchivePath.partial"
  if (Test-Path -LiteralPath $partialPath) {
    Remove-Item -LiteralPath $partialPath -Force
  }

  try {
    Write-Output "Downloading pinned OpenWrt SDK from $artifactUrl"
    Invoke-WebRequest -Uri $artifactUrl -OutFile $partialPath
    Move-Item -LiteralPath $partialPath -Destination $resolvedArchivePath -Force
  } finally {
    if (Test-Path -LiteralPath $partialPath) {
      Remove-Item -LiteralPath $partialPath -Force
    }
  }
}

$actualSha256 = (Get-FileHash -LiteralPath $resolvedArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha256 -ne $artifact.sha256) {
  throw "OpenWrt SDK checksum mismatch. Expected $($artifact.sha256), found $actualSha256."
}

[pscustomobject]@{
  Distribution = $profile.buildBaseline.distribution
  Release = $profile.buildBaseline.release
  Target = $profile.buildBaseline.target
  PackageManager = $profile.buildBaseline.packageManager
  ArchivePath = $resolvedArchivePath
  Bytes = (Get-Item -LiteralPath $resolvedArchivePath).Length
  SHA256 = $actualSha256
  ChecksumVerified = $true
  ExtractionRequiredOnLinux = $true
  DeviceChanged = $false
}
