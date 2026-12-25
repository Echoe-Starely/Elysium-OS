[CmdletBinding()]
param(
  [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$targetTriple = 'x86_64-unknown-linux-musl'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $OutputDirectory) {
  $OutputDirectory = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64'
}
$resolvedOutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$targetBinary = Join-Path $projectRoot "target\$targetTriple\release\elysiumd"
$outputBinary = Join-Path $resolvedOutputDirectory 'elysiumd'
$checksumPath = Join-Path $resolvedOutputDirectory 'elysiumd.sha256'
$networkTargetBinary = Join-Path $projectRoot "target\$targetTriple\release\elysium-networkd"
$networkOutputBinary = Join-Path $resolvedOutputDirectory 'elysium-networkd'
$networkChecksumPath = Join-Path $resolvedOutputDirectory 'elysium-networkd.sha256'

$installedTargets = & rustup target list --installed
if ($LASTEXITCODE -ne 0) {
  throw 'Unable to read installed Rust targets.'
}
if ($installedTargets -notcontains $targetTriple) {
  throw "Rust target '$targetTriple' is not installed. Run: rustup target add $targetTriple"
}

Push-Location $projectRoot
try {
  & cargo build --release --target $targetTriple
  if ($LASTEXITCODE -ne 0) {
    throw "Cross compilation failed with exit code $LASTEXITCODE"
  }
} finally {
  Pop-Location
}

function Test-StaticElf64 {
  param([Parameter(Mandatory)][string]$Path)
  $candidateBytes = [System.IO.File]::ReadAllBytes($Path)
  if ($candidateBytes.Length -lt 64 -or
      $candidateBytes[0] -ne 0x7F -or $candidateBytes[1] -ne 0x45 -or $candidateBytes[2] -ne 0x4C -or $candidateBytes[3] -ne 0x46 -or
      $candidateBytes[4] -ne 2 -or $candidateBytes[5] -ne 1 -or [BitConverter]::ToUInt16($candidateBytes, 18) -ne 62) {
    throw "$Path is not a little-endian x86-64 ELF64 binary."
  }
  $programHeaderOffset = [BitConverter]::ToUInt64($candidateBytes, 32)
  $programHeaderSize = [BitConverter]::ToUInt16($candidateBytes, 54)
  $programHeaderCount = [BitConverter]::ToUInt16($candidateBytes, 56)
  $hasInterpreter = $false
  $neededLibraryCount = 0
  for ($index = 0; $index -lt $programHeaderCount; $index++) {
    $headerOffset = [int]($programHeaderOffset + $index * $programHeaderSize)
    $programType = [BitConverter]::ToUInt32($candidateBytes, $headerOffset)
    if ($programType -eq 3) { $hasInterpreter = $true }
    if ($programType -ne 2) { continue }
    $dynamicOffset = [BitConverter]::ToUInt64($candidateBytes, $headerOffset + 8)
    $dynamicSize = [BitConverter]::ToUInt64($candidateBytes, $headerOffset + 32)
    for ($entryOffset = 0; $entryOffset -lt $dynamicSize; $entryOffset += 16) {
      $tag = [BitConverter]::ToInt64($candidateBytes, [int]($dynamicOffset + $entryOffset))
      if ($tag -eq 0) { break }
      if ($tag -eq 1) { $neededLibraryCount++ }
    }
  }
  if ($hasInterpreter -or $neededLibraryCount -ne 0) {
    throw "$Path is not self-contained (interpreter=$hasInterpreter, needed libraries=$neededLibraryCount)."
  }
  return $candidateBytes
}

New-Item -ItemType Directory -Path $resolvedOutputDirectory -Force | Out-Null
$bytes = Test-StaticElf64 -Path $targetBinary
$networkBytes = Test-StaticElf64 -Path $networkTargetBinary
Copy-Item -LiteralPath $targetBinary -Destination $outputBinary -Force
Copy-Item -LiteralPath $networkTargetBinary -Destination $networkOutputBinary -Force
$hash = (Get-FileHash -LiteralPath $outputBinary -Algorithm SHA256).Hash.ToLowerInvariant()
$networkHash = (Get-FileHash -LiteralPath $networkOutputBinary -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content -LiteralPath $checksumPath -Encoding ascii -Value "$hash  elysiumd"
Set-Content -LiteralPath $networkChecksumPath -Encoding ascii -Value "$networkHash  elysium-networkd"

[pscustomobject]@{
  Path = $outputBinary
  Bytes = $bytes.Length
  SHA256 = $hash
  NetworkPath = $networkOutputBinary
  NetworkBytes = $networkBytes.Length
  NetworkSHA256 = $networkHash
  Format = 'ELF64 little-endian x86-64 static PIE'
}
