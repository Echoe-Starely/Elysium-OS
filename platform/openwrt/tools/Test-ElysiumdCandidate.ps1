[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [ValidatePattern('^[A-Za-z0-9.-]+$')]
  [string]$RouterAddress,

  [string]$ArtifactPath,

  [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $ArtifactPath) {
  $ArtifactPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysiumd'
}
if (-not $OutputPath) {
  $OutputPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\n5105-live-snapshot.json'
}
$resolvedArtifactPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArtifactPath)
$resolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$remotePath = '/tmp/elysiumd-candidate'
$remoteOutputPath = '/tmp/elysiumd-candidate-snapshot.json'

if (-not (Test-Path -LiteralPath $resolvedArtifactPath -PathType Leaf)) {
  throw "Candidate artifact not found: $resolvedArtifactPath"
}

Write-Output 'Uploading the candidate to volatile /tmp storage. No service or startup entry will be created.'
& scp $resolvedArtifactPath "root@${RouterAddress}:$remotePath"
if ($LASTEXITCODE -ne 0) {
  throw "Candidate upload failed with exit code $LASTEXITCODE"
}

$remoteCommand = "if chmod 700 $remotePath && ELYSIUMD_SOURCE=openwrt $remotePath --snapshot > $remoteOutputPath; then base64 $remoteOutputPath; status=`$?; else status=`$?; fi; rm -f $remotePath $remoteOutputPath; exit `$status"
$snapshotBase64 = (& ssh "root@$RouterAddress" $remoteCommand) -join ''
if ($LASTEXITCODE -ne 0) {
  throw "Candidate snapshot failed with exit code $LASTEXITCODE. The candidate cleanup command was requested."
}

try {
  $snapshotBytes = [Convert]::FromBase64String($snapshotBase64)
  $utf8 = [Text.UTF8Encoding]::new($false, $true)
  $snapshotJson = $utf8.GetString($snapshotBytes)
  $snapshot = $snapshotJson | ConvertFrom-Json -ErrorAction Stop
} catch {
  throw "Candidate returned a snapshot that could not be decoded as Base64 UTF-8 JSON: $($_.Exception.Message)"
}
if ($snapshot.schemaVersion -ne 2 -or $snapshot.source -ne 'openwrt') {
  throw "Candidate returned an unexpected contract (schema=$($snapshot.schemaVersion), source=$($snapshot.source))."
}

$outputDirectory = Split-Path -Parent $resolvedOutputPath
if ($outputDirectory -and -not (Test-Path -LiteralPath $outputDirectory)) {
  New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
}
[IO.File]::WriteAllText($resolvedOutputPath, $snapshotJson, [Text.UTF8Encoding]::new($false))

[pscustomobject]@{
  OutputPath = $resolvedOutputPath
  Hostname = $snapshot.device.hostname
  Model = $snapshot.device.model
  Kernel = $snapshot.device.kernelVersion
  Ports = @($snapshot.ports).Count
  CandidateRemovedFromRouter = $true
}
