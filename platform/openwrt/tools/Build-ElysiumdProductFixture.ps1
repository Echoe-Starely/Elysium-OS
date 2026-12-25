[CmdletBinding()]
param(
  [string]$WslDistribution = 'Ubuntu-24.04',
  [Parameter(Mandatory)]
  [ValidateRange(1000, 9999)]
  [int]$PackageRelease,
  [switch]$IncludeWorld
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$profilePath = Join-Path $projectRoot 'platform\openwrt\profiles\n5105\profile.json'
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$sdk = $profile.buildBaseline.artifacts.sdk
$archivePath = Join-Path $projectRoot ".tmp\openwrt-sdk\downloads\$($sdk.filename)"
$packageSourcePath = Join-Path $projectRoot 'platform\openwrt\package\elysiumd'
$fixtureRoot = Join-Path $projectRoot ".tmp\openwrt-product-fixture\r$PackageRelease"
$fixturePackagePath = Join-Path $fixtureRoot 'package\elysiumd'
$outputDirectory = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-product-fixture'
$candidatePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysiumd'
$candidateChecksumPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysiumd.sha256'
$networkCandidatePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysium-networkd'
$networkCandidateChecksumPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysium-networkd.sha256'
$artifactName = "elysiumd-0.1.0-r$PackageRelease.apk"
$artifactPath = Join-Path $outputDirectory $artifactName
$manifestPath = Join-Path $outputDirectory "elysiumd-0.1.0-r$PackageRelease.json"
$buildLogPath = Join-Path $outputDirectory "elysiumd-0.1.0-r$PackageRelease-build.log"

if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
  throw "Pinned OpenWrt SDK is missing: $archivePath"
}
$archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($archiveHash -ne $sdk.sha256) {
  throw "Pinned OpenWrt SDK checksum mismatch: $archiveHash"
}
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
  throw 'WSL is required to build the current-source OpenWrt APK product fixture.'
}

& (Join-Path $PSScriptRoot 'Build-Elysiumd.ps1') | Out-Null
if (-not (Test-Path -LiteralPath $candidatePath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $candidateChecksumPath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $networkCandidatePath -PathType Leaf) -or
    -not (Test-Path -LiteralPath $networkCandidateChecksumPath -PathType Leaf)) {
  throw 'The current-source cross-compiled candidate or checksum is missing.'
}
$networkCandidate = Get-Item -LiteralPath $networkCandidatePath
$networkCandidateHash = (Get-FileHash -LiteralPath $networkCandidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
$networkChecksumLine = (Get-Content -LiteralPath $networkCandidateChecksumPath -Raw -Encoding ASCII).Trim()
if ($networkChecksumLine -ne "$networkCandidateHash  elysium-networkd") {
  throw 'The network control candidate checksum file does not match the binary.'
}
$candidate = Get-Item -LiteralPath $candidatePath
$candidateHash = (Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
$checksumLine = (Get-Content -LiteralPath $candidateChecksumPath -Raw -Encoding ASCII).Trim()
if ($checksumLine -ne "$candidateHash  elysiumd") {
  throw 'The current-source candidate checksum file does not match the binary.'
}

New-Item -ItemType Directory -Path $fixturePackagePath -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $packageSourcePath 'files') -Destination $fixturePackagePath -Recurse -Force
$makefile = Get-Content -LiteralPath (Join-Path $packageSourcePath 'Makefile') -Raw -Encoding UTF8
$releaseMatches = [regex]::Matches($makefile, '(?m)^PKG_RELEASE:=1$')
if ($releaseMatches.Count -ne 1) {
  throw 'The package recipe no longer has exactly one PKG_RELEASE:=1 declaration.'
}
$fixtureMakefile = [regex]::Replace($makefile, '(?m)^PKG_RELEASE:=1$', "PKG_RELEASE:=$PackageRelease")
if ($IncludeWorld) {
  if ([regex]::Matches($fixtureMakefile, '(?m)^ELYSIUM_WORLD_INCLUDED:=0$').Count -ne 1) {
    throw 'World package option is unavailable.'
  }
  $fixtureMakefile = [regex]::Replace($fixtureMakefile, '(?m)^ELYSIUM_WORLD_INCLUDED:=0$', 'ELYSIUM_WORLD_INCLUDED:=1')
}
[IO.File]::WriteAllText((Join-Path $fixturePackagePath 'Makefile'), $fixtureMakefile, [Text.UTF8Encoding]::new($false))

function ConvertTo-WslPath {
  param([Parameter(Mandatory)][string]$Path)

  $fullPath = [IO.Path]::GetFullPath($Path)
  if ($fullPath -notmatch '^([A-Za-z]):\\(.*)$') {
    throw "Only absolute Windows drive paths can be converted for WSL: $fullPath"
  }
  $drive = $Matches[1].ToLowerInvariant()
  $tail = $Matches[2] -replace '\\', '/'
  return "/mnt/$drive/$tail"
}

$buildScript = ConvertTo-WslPath (Join-Path $PSScriptRoot 'build-elysiumd-upgrade-fixture.sh')
$wslArchive = ConvertTo-WslPath $archivePath
$wslPackage = ConvertTo-WslPath $fixturePackagePath
$wslProjectRoot = ConvertTo-WslPath $projectRoot
$wslOutput = ConvertTo-WslPath $outputDirectory

New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$buildOutput = (& wsl.exe -d $WslDistribution -- bash $buildScript $wslArchive $wslPackage $wslProjectRoot $wslOutput ([string]$PackageRelease) 2>&1) -join "`n"
$buildExitCode = $LASTEXITCODE
[IO.File]::WriteAllText($buildLogPath, $buildOutput, [Text.UTF8Encoding]::new($false))
if ($buildExitCode -ne 0) {
  throw "OpenWrt SDK product fixture build failed with exit code $buildExitCode. See $buildLogPath"
}
if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
  throw "Product fixture was not copied to the expected location: $artifactPath"
}
$artifactMetadataPath = "$artifactPath.adb"
if (-not (Test-Path -LiteralPath $artifactMetadataPath -PathType Leaf)) {
  throw "Product fixture metadata was not copied to the expected location: $artifactMetadataPath"
}
$artifactMetadata = Get-Content -LiteralPath $artifactMetadataPath -Raw -Encoding UTF8
$dependencyBlock = [regex]::Match($artifactMetadata, '(?ms)^  depends:.*?(?=^  [A-Za-z][A-Za-z-]*:|^paths:)')
if (-not $dependencyBlock.Success -or
    $dependencyBlock.Value -notmatch '(?m)^    - procd$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - mwan3$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - ddns-scripts$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - ddns-scripts-services$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - ddns-scripts-cloudflare$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - ddns-scripts-noip$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - wireguard-tools$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - kmod-wireguard$' -or
    $dependencyBlock.Value -notmatch '(?m)^    - tune2fs$') {
  throw 'The built product fixture does not declare the complete network runtime dependency set.'
}

$artifact = Get-Item -LiteralPath $artifactPath
$artifactHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
$recipeHash = (Get-FileHash -LiteralPath (Join-Path $fixturePackagePath 'Makefile') -Algorithm SHA256).Hash.ToLowerInvariant()
$sourceRevision = (& git -C $projectRoot rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0) {
  throw 'Unable to record the source revision for the product fixture.'
}
$manifest = [ordered]@{
  schemaVersion = 1
  purpose = 'NET-PRODUCT-001..010 current-source isolated QEMU fixture'
  testOnly = $true
  worldIncluded = [bool]$IncludeWorld
  package = [ordered]@{
    name = 'elysiumd'
    version = "0.1.0-r$PackageRelease"
    architecture = 'x86_64'
    filename = $artifact.Name
    bytes = $artifact.Length
    sha256 = $artifactHash
  }
  currentSource = [ordered]@{
    revision = $sourceRevision
    candidateFilename = $candidate.Name
    candidateBytes = $candidate.Length
    candidateSha256 = $candidateHash
    networkCandidateFilename = $networkCandidate.Name
    networkCandidateBytes = $networkCandidate.Length
    networkCandidateSha256 = $networkCandidateHash
    recipeSha256 = $recipeHash
    runtimeDependencies = @('procd', 'mwan3', 'ddns-scripts', 'ddns-scripts-services', 'ddns-scripts-cloudflare', 'ddns-scripts-noip', 'wireguard-tools', 'kmod-wireguard', 'tune2fs')
    sdkFilename = $sdk.filename
    sdkSha256 = $archiveHash
  }
}
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

[pscustomobject]@{
  Package = $artifact.Name
  Bytes = $artifact.Length
  SHA256 = $artifactHash
  CandidateSHA256 = $candidateHash
  NetworkCandidateSHA256 = $networkCandidateHash
  SourceRevision = $sourceRevision
  Manifest = $manifestPath
  BuildLog = $buildLogPath
  TestOnly = $true
  DeviceChanged = $false
}
