[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidatePattern('^[A-Za-z0-9.-]+$')]
  [string]$RouterAddress,

  [string]$OutputPath = (Join-Path $PWD '.tmp/device-baselines/n5105-readonly-baseline.txt')
)

$ErrorActionPreference = 'Stop'
$collectorPath = Join-Path $PSScriptRoot 'collect-readonly.sh'
if (-not (Test-Path -LiteralPath $collectorPath -PathType Leaf)) {
  throw "Collector not found: $collectorPath"
}

$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$outputDirectory = Split-Path -Parent $resolvedOutputPath
if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
  New-Item -ItemType Directory -Path $outputDirectory | Out-Null
}

$collector = (Get-Content -Raw -LiteralPath $collectorPath).TrimEnd("`r", "`n")
# Windows PowerShell appends CRLF when piping a string to a native process. Keep
# that transport-only carriage return on a shell comment so OpenWrt ash ignores it.
$collectorPayload = "$collector`n# powershell-transport-terminator"
$collectorPayload | & ssh "root@$RouterAddress" 'sh -s' | Set-Content -LiteralPath $resolvedOutputPath -Encoding utf8
if ($LASTEXITCODE -ne 0) {
  throw "SSH collection failed with exit code $LASTEXITCODE"
}

Write-Output "Read-only baseline saved to $resolvedOutputPath"
