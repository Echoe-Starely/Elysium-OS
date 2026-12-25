[CmdletBinding()]
param(
  [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$targetTriple = 'x86_64-unknown-linux-musl'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $OutputDirectory) {
  $OutputDirectory = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\test-probes'
}
$resolvedOutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$targetBinary = Join-Path $projectRoot "target\$targetTriple\release\examples\openwrt-multi-uplink-candidate-probe"
$outputBinary = Join-Path $resolvedOutputDirectory 'openwrt-multi-uplink-candidate-probe'
$checksumPath = Join-Path $resolvedOutputDirectory 'openwrt-multi-uplink-candidate-probe.sha256'

Push-Location $projectRoot
try {
  & cargo build --release --target $targetTriple --example openwrt-multi-uplink-candidate-probe
  if ($LASTEXITCODE -ne 0) {
    throw "OpenWrt multi-uplink candidate probe cross compilation failed with exit code $LASTEXITCODE"
  }
} finally {
  Pop-Location
}

$bytes = [System.IO.File]::ReadAllBytes($targetBinary)
$isElf64X8664 =
  $bytes.Length -ge 64 -and
  $bytes[0] -eq 0x7F -and $bytes[1] -eq 0x45 -and $bytes[2] -eq 0x4C -and $bytes[3] -eq 0x46 -and
  $bytes[4] -eq 2 -and $bytes[5] -eq 1 -and
  [BitConverter]::ToUInt16($bytes, 18) -eq 62
if (-not $isElf64X8664) {
  throw 'Cross-compiled OpenWrt multi-uplink candidate probe is not a little-endian x86-64 ELF64 binary.'
}

New-Item -ItemType Directory -Path $resolvedOutputDirectory -Force | Out-Null
Copy-Item -LiteralPath $targetBinary -Destination $outputBinary -Force
$hash = (Get-FileHash -LiteralPath $outputBinary -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText(
  $checksumPath,
  "$hash  openwrt-multi-uplink-candidate-probe`n",
  [System.Text.Encoding]::ASCII
)

[pscustomobject]@{
  Path = $outputBinary
  Bytes = $bytes.Length
  SHA256 = $hash
  Format = 'ELF64 little-endian x86-64 static PIE'
  TestOnly = $true
}
