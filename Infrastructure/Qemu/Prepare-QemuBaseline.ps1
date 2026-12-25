[CmdletBinding()]
param(
  [switch]$Download,
  [string]$ArchivePath,
  [string]$ImagePath
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$profilePath = Join-Path $projectRoot 'platform\openwrt\profiles\n5105\profile.json'
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$artifact = $profile.buildBaseline.artifacts.qemuSmoke

if (-not $ArchivePath) {
  $ArchivePath = Join-Path $projectRoot ".tmp\qemu\downloads\$($artifact.filename)"
}
if (-not $ImagePath) {
  $imageFilename = $artifact.filename -replace '\.gz$', ''
  $ImagePath = Join-Path $projectRoot ".tmp\qemu\images\$imageFilename"
}
$resolvedArchivePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArchivePath)
$resolvedImagePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ImagePath)
$artifactUrl = [Uri]::new([Uri]$profile.buildBaseline.source, $artifact.filename).AbsoluteUri

if (-not (Test-Path -LiteralPath $resolvedArchivePath -PathType Leaf)) {
  if (-not $Download) {
    throw "Pinned OpenWrt archive is not present. Run again with -Download or place it at: $resolvedArchivePath"
  }
  $archiveDirectory = Split-Path -Parent $resolvedArchivePath
  New-Item -ItemType Directory -Path $archiveDirectory -Force | Out-Null
  Write-Output "Downloading pinned OpenWrt artifact from $artifactUrl"
  Invoke-WebRequest -Uri $artifactUrl -OutFile $resolvedArchivePath
}

$actualSha256 = (Get-FileHash -LiteralPath $resolvedArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actualSha256 -ne $artifact.sha256) {
  throw "OpenWrt archive checksum mismatch. Expected $($artifact.sha256), found $actualSha256."
}

if (-not (Test-Path -LiteralPath $resolvedImagePath -PathType Leaf)) {
  $imageDirectory = Split-Path -Parent $resolvedImagePath
  New-Item -ItemType Directory -Path $imageDirectory -Force | Out-Null
  $sourceStream = [System.IO.File]::OpenRead($resolvedArchivePath)
  try {
    $gzipStream = [System.IO.Compression.GZipStream]::new($sourceStream, [System.IO.Compression.CompressionMode]::Decompress)
    try {
      $destinationStream = [System.IO.File]::Create($resolvedImagePath)
      try {
        $gzipStream.CopyTo($destinationStream)
      } finally {
        $destinationStream.Dispose()
      }
    } finally {
      $gzipStream.Dispose()
    }
  } finally {
    $sourceStream.Dispose()
  }
}

[pscustomobject]@{
  Release = $profile.buildBaseline.release
  ArchivePath = $resolvedArchivePath
  ArchiveSha256 = $actualSha256
  ImagePath = $resolvedImagePath
  BaseImageWillRemainUnmodified = $true
}
