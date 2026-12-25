[CmdletBinding()]
param(
  [switch]$Download,
  [switch]$VerifyApkStructure,
  [string]$CacheDirectory,
  [string]$WslDistribution = 'Ubuntu-24.04',
  [string]$ApkToolPath = '/root/.cache/elysium-openwrt-sdk-25.12.5/openwrt-sdk-25.12.5-x86-64_gcc-14.3.0_musl.Linux-x86_64/staging_dir/host/bin/apk'
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$manifestPath = Join-Path $projectRoot 'platform\openwrt\profiles\multi-uplink-artifacts.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop

if (-not $CacheDirectory) {
  $CacheDirectory = Join-Path $projectRoot '.tmp\openwrt-dependencies\multi-uplink'
}

$resolvedCacheDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($CacheDirectory)
$indexDirectory = Join-Path $resolvedCacheDirectory 'indexes'
$packageDirectory = Join-Path $resolvedCacheDirectory 'packages'

function Assert-PinnedFile {
  param(
    [Parameter(Mandatory)] [string]$Uri,
    [Parameter(Mandatory)] [string]$Path,
    [Parameter(Mandatory)] [long]$ExpectedBytes,
    [Parameter(Mandatory)] [string]$ExpectedSha256,
    [Parameter(Mandatory)] [bool]$AllowDownload
  )

  $isValid = $false
  if (Test-Path -LiteralPath $Path -PathType Leaf) {
    $existing = Get-Item -LiteralPath $Path
    $existingHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    $isValid = $existing.Length -eq $ExpectedBytes -and $existingHash -eq $ExpectedSha256
  }

  if (-not $isValid) {
    if (-not $AllowDownload) {
      throw "Pinned file is missing or invalid: $Path. Run again with -Download."
    }

    $parent = Split-Path -Parent $Path
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    $partialPath = "$Path.partial"
    if (Test-Path -LiteralPath $partialPath) {
      Remove-Item -LiteralPath $partialPath -Force
    }

    try {
      Write-Verbose "Downloading pinned file: $Uri"
      Invoke-WebRequest -Uri $Uri -OutFile $partialPath
      $downloaded = Get-Item -LiteralPath $partialPath
      $downloadedHash = (Get-FileHash -LiteralPath $partialPath -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($downloaded.Length -ne $ExpectedBytes -or $downloadedHash -ne $ExpectedSha256) {
        throw "Downloaded file does not match the frozen size or SHA-256: $Uri"
      }
      Move-Item -LiteralPath $partialPath -Destination $Path -Force
    } finally {
      if (Test-Path -LiteralPath $partialPath) {
        Remove-Item -LiteralPath $partialPath -Force
      }
    }
  }

  $actual = Get-Item -LiteralPath $Path
  $actualHash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($actual.Length -ne $ExpectedBytes -or $actualHash -ne $ExpectedSha256) {
    throw "Pinned file verification failed: $Path"
  }
}

if ($manifest.schemaVersion -ne 1 -or
    $manifest.openWrtRelease -ne '25.12.5' -or
    $manifest.architecture -ne 'x86_64' -or
    $manifest.resolver.constraint -ne 'mwan3=2.12.0-r3' -or
    $manifest.repositoryCount -ne 5 -or
    $manifest.packageCount -ne 50 -or
    $manifest.totalBytes -ne 1574474) {
  throw 'The multi-uplink artifact manifest does not match the supported frozen baseline.'
}

if ($manifest.packageCount -ne $manifest.artifacts.Count -or
    $manifest.repositoryCount -ne $manifest.repositories.Count) {
  throw 'The multi-uplink artifact manifest count fields are inconsistent.'
}

$calculatedBytes = ($manifest.artifacts | Measure-Object -Property bytes -Sum).Sum
if ($calculatedBytes -ne $manifest.totalBytes) {
  throw 'The multi-uplink artifact manifest total byte count is inconsistent.'
}

$repositoryById = @{}
foreach ($repository in $manifest.repositories) {
  if ($repositoryById.ContainsKey($repository.id)) {
    throw "Duplicate repository id in manifest: $($repository.id)"
  }
  if (-not ([Uri]$repository.baseUrl).IsAbsoluteUri -or
      ([Uri]$repository.baseUrl).Scheme -ne 'https' -or
      ([Uri]$repository.baseUrl).Host -ne 'downloads.openwrt.org') {
    throw "Repository is not an official HTTPS OpenWrt download URL: $($repository.baseUrl)"
  }
  $repositoryById[$repository.id] = $repository

  $repositoryFiles = @($repository.index, $repository.signatureAsc)
  if ($null -ne $repository.signatureSig) {
    $repositoryFiles += $repository.signatureSig
  }
  foreach ($repositoryFile in $repositoryFiles) {
    $remoteUri = [Uri]::new([Uri]$repository.baseUrl, $repositoryFile.remoteFilename).AbsoluteUri
    $localPath = Join-Path $indexDirectory $repositoryFile.localFilename
    Assert-PinnedFile -Uri $remoteUri -Path $localPath -ExpectedBytes $repositoryFile.bytes -ExpectedSha256 $repositoryFile.sha256 -AllowDownload $Download.IsPresent
  }
}

$seenNames = @{}
$seenFiles = @{}
foreach ($artifact in $manifest.artifacts) {
  if ($seenNames.ContainsKey($artifact.name)) {
    throw "Duplicate package name in manifest: $($artifact.name)"
  }
  if ($seenFiles.ContainsKey($artifact.filename)) {
    throw "Duplicate package filename in manifest: $($artifact.filename)"
  }
  if ($artifact.filename -notmatch '^[A-Za-z0-9._+~-]+\.apk$') {
    throw "Unsafe package filename in manifest: $($artifact.filename)"
  }
  if ($artifact.indexPackageHash -notmatch '^[0-9a-f]{64}$' -or
      $artifact.sha256 -notmatch '^[0-9a-f]{64}$') {
    throw "Invalid frozen hash for package: $($artifact.filename)"
  }
  if (-not $repositoryById.ContainsKey($artifact.repository)) {
    throw "Unknown repository id for $($artifact.filename): $($artifact.repository)"
  }

  $expectedUri = [Uri]::new([Uri]$repositoryById[$artifact.repository].baseUrl, $artifact.filename).AbsoluteUri
  if ($artifact.url -ne $expectedUri) {
    throw "Package URL does not match its frozen repository: $($artifact.filename)"
  }

  $seenNames[$artifact.name] = $true
  $seenFiles[$artifact.filename] = $true
  $localPath = Join-Path $packageDirectory $artifact.filename
  Assert-PinnedFile -Uri $artifact.url -Path $localPath -ExpectedBytes $artifact.bytes -ExpectedSha256 $artifact.sha256 -AllowDownload $Download.IsPresent
}

$mwan3 = @($manifest.artifacts | Where-Object { $_.name -eq 'mwan3' })
if ($mwan3.Count -ne 1 -or $mwan3[0].version -ne '2.12.0-r3') {
  throw 'The frozen closure must contain exactly mwan3 2.12.0-r3.'
}

$structuralVerification = $false
if ($VerifyApkStructure) {
  $wslPathOutput = & wsl.exe --distribution $WslDistribution --exec wslpath -a -u $packageDirectory
  if ($LASTEXITCODE -ne 0 -or -not $wslPathOutput) {
    throw 'Could not map the package cache into WSL.'
  }
  $wslPackageDirectory = ($wslPathOutput | Select-Object -Last 1).Trim()

  $wslPackagePaths = @($manifest.artifacts | ForEach-Object { "$wslPackageDirectory/$($_.filename)" })
  $apkVerificationOutput = & wsl.exe --distribution $WslDistribution --exec $ApkToolPath verify --allow-untrusted @wslPackagePaths
  $apkVerificationExitCode = $LASTEXITCODE
  if ($apkVerificationExitCode -ne 0) {
    throw 'OpenWrt SDK apk structural verification failed.'
  }
  $apkVerificationOutput | ForEach-Object { Write-Verbose $_ }
  $structuralVerification = $true
}

[pscustomobject]@{
  Release = $manifest.openWrtRelease
  Architecture = $manifest.architecture
  KernelAbi = $manifest.kernelAbi
  Package = 'mwan3'
  PackageVersion = $mwan3[0].version
  RepositoryCount = $manifest.repositoryCount
  PackageCount = $manifest.packageCount
  TotalBytes = $manifest.totalBytes
  HashesVerified = $true
  ApkStructureVerified = $structuralVerification
  CryptographicTrustDeferredToQemu = $true
  CacheDirectory = $resolvedCacheDirectory
  DeviceChanged = $false
}
