[CmdletBinding()]
param(
  [string]$WslDistribution = 'Ubuntu-24.04',
  [int]$PackageRelease = 2
)

$ErrorActionPreference = 'Stop'
if ($PackageRelease -le 1) {
  throw 'The upgrade fixture release must be greater than the validated r1 package.'
}

$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$profilePath = Join-Path $projectRoot 'platform\openwrt\profiles\n5105\profile.json'
$profile = Get-Content -LiteralPath $profilePath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
$sdk = $profile.buildBaseline.artifacts.sdk
$archivePath = Join-Path $projectRoot ".tmp\openwrt-sdk\downloads\$($sdk.filename)"
$packageSourcePath = Join-Path $projectRoot 'platform\openwrt\package\elysiumd'
$validatedArtifactPath = Join-Path $packageSourcePath 'validation-artifact.json'
$candidatePath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysiumd'
$fixtureRoot = Join-Path $projectRoot ".tmp\openwrt-upgrade-fixture\r$PackageRelease"
$fixturePackagePath = Join-Path $fixtureRoot 'package\elysiumd'
$outputDirectory = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\apk-upgrade-fixture'
$artifactName = "elysiumd-0.1.0-r$PackageRelease.apk"
$artifactPath = Join-Path $outputDirectory $artifactName
$manifestPath = Join-Path $outputDirectory "elysiumd-0.1.0-r$PackageRelease.json"
$buildLogPath = Join-Path $outputDirectory "elysiumd-0.1.0-r$PackageRelease-build.log"

if (-not (Test-Path -LiteralPath $archivePath -PathType Leaf)) {
  throw "Pinned OpenWrt SDK is missing: $archivePath"
}
$validatedArtifact = Get-Content -LiteralPath $validatedArtifactPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
if (-not (Test-Path -LiteralPath $candidatePath -PathType Leaf)) {
  throw "The frozen r1 candidate is missing: $candidatePath"
}
$candidateHash = (Get-FileHash -LiteralPath $candidatePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($candidateHash -ne $validatedArtifact.buildBaseline.candidateSha256) {
  throw "Refusing to claim an upgrade-only fixture: the current candidate hash $candidateHash does not match the frozen r1 candidate $($validatedArtifact.buildBaseline.candidateSha256)."
}
$archiveHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($archiveHash -ne $sdk.sha256) {
  throw "Pinned OpenWrt SDK checksum mismatch: $archiveHash"
}
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
  throw 'WSL is required to build the OpenWrt APK upgrade fixture.'
}

New-Item -ItemType Directory -Path $fixturePackagePath -Force | Out-Null
Copy-Item -LiteralPath (Join-Path $packageSourcePath 'files') -Destination $fixturePackagePath -Recurse -Force
$makefile = Get-Content -LiteralPath (Join-Path $packageSourcePath 'Makefile') -Raw -Encoding UTF8
$releaseMatches = [regex]::Matches($makefile, '(?m)^PKG_RELEASE:=1$')
if ($releaseMatches.Count -ne 1) {
  throw 'The validated package recipe no longer has exactly one PKG_RELEASE:=1 declaration.'
}
$fixtureMakefile = [regex]::Replace($makefile, '(?m)^PKG_RELEASE:=1$', "PKG_RELEASE:=$PackageRelease")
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
  throw "OpenWrt SDK upgrade fixture build failed with exit code $buildExitCode. See $buildLogPath"
}
if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
  throw "Upgrade fixture was not copied to the expected location: $artifactPath"
}

$artifact = Get-Item -LiteralPath $artifactPath
$artifactHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
$recipeHash = (Get-FileHash -LiteralPath (Join-Path $fixturePackagePath 'Makefile') -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = [ordered]@{
  schemaVersion = 1
  purpose = 'PKG-UPGRADE-001 isolated QEMU fixture'
  testOnly = $true
  package = [ordered]@{
    name = 'elysiumd'
    version = "0.1.0-r$PackageRelease"
    architecture = 'x86_64'
    filename = $artifact.Name
    bytes = $artifact.Length
    sha256 = $artifactHash
  }
  derivedFrom = [ordered]@{
    validatedRelease = '0.1.0-r1'
    onlyRecipeChange = "PKG_RELEASE:=$PackageRelease"
    recipeSha256 = $recipeHash
    sdkFilename = $sdk.filename
    sdkSha256 = $archiveHash
  }
}
[IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 6), [Text.UTF8Encoding]::new($false))

[pscustomobject]@{
  Package = $artifact.Name
  Bytes = $artifact.Length
  SHA256 = $artifactHash
  Manifest = $manifestPath
  BuildLog = $buildLogPath
  TestOnly = $true
  DeviceChanged = $false
}
