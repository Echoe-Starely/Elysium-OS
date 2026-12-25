[CmdletBinding()]
param(
  [string]$BaselinePath,
  [ValidateRange(1, 10)]
  [int]$ExpectedPortCount = 4,
  [ValidateRange(0, 65535)]
  [int]$LocalPort = 0,
  [string]$EvidencePath
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
if (-not $BaselinePath) {
  $BaselinePath = Join-Path $projectRoot '.tmp\device-baselines\n5105-readonly-baseline.txt'
}
if (-not $EvidencePath) {
  $EvidencePath = Join-Path $projectRoot '.tmp\device-baselines\n5105-network-port-inventory.json'
}

$resolvedBaselinePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($BaselinePath)
$resolvedEvidencePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EvidencePath)
if (-not (Test-Path -LiteralPath $resolvedBaselinePath -PathType Leaf)) {
  throw "Read-only device baseline not found: $resolvedBaselinePath"
}
if ($LocalPort -eq 0) {
  $portReservation = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
  $portReservation.Start()
  try {
    $LocalPort = ([System.Net.IPEndPoint]$portReservation.LocalEndpoint).Port
  } finally {
    $portReservation.Stop()
  }
}

Push-Location $projectRoot
try {
  & cargo build -p elysiumd
  if ($LASTEXITCODE -ne 0) {
    throw "elysiumd build failed with exit code $LASTEXITCODE"
  }

  $binaryPath = Join-Path $projectRoot 'target\debug\elysiumd.exe'
  $previousSource = [Environment]::GetEnvironmentVariable('ELYSIUMD_SOURCE', 'Process')
  $previousBaseline = [Environment]::GetEnvironmentVariable('ELYSIUMD_OPENWRT_BASELINE', 'Process')
  $previousBind = [Environment]::GetEnvironmentVariable('ELYSIUMD_BIND', 'Process')
  $env:ELYSIUMD_SOURCE = 'openwrt'
  $env:ELYSIUMD_OPENWRT_BASELINE = $resolvedBaselinePath
  $env:ELYSIUMD_BIND = "127.0.0.1:$LocalPort"

  $elysiumProcess = Start-Process -FilePath $binaryPath -PassThru -WindowStyle Hidden
  try {
    $response = $null
    for ($attempt = 0; $attempt -lt 30 -and $null -eq $response; $attempt++) {
      try {
        $response = Invoke-WebRequest -Uri "http://127.0.0.1:$LocalPort/api/v1/network/ports" -TimeoutSec 1
      } catch {
        if ($elysiumProcess.HasExited) {
          throw "elysiumd exited before the network port inventory became ready."
        }
        Start-Sleep -Milliseconds 100
      }
    }
    if ($null -eq $response) {
      throw 'Read-only network port inventory endpoint did not become ready.'
    }
    if ($response.StatusCode -ne 200) {
      throw "Network port inventory returned HTTP $($response.StatusCode)."
    }

    $evidenceDirectory = Split-Path -Parent $resolvedEvidencePath
    [System.IO.Directory]::CreateDirectory($evidenceDirectory) | Out-Null
    [System.IO.File]::WriteAllText(
      $resolvedEvidencePath,
      $response.Content,
      [System.Text.UTF8Encoding]::new($false)
    )

    $validatorPath = Join-Path $projectRoot 'tests\Validate-NetworkPortInventory.mjs'
    $validationOutput = (& node $validatorPath $resolvedEvidencePath $ExpectedPortCount 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) {
      throw "Frontend network port inventory contract rejected the response:`n$validationOutput"
    }
    Write-Output $validationOutput
  } finally {
    if ($elysiumProcess -and -not $elysiumProcess.HasExited) {
      Stop-Process -Id $elysiumProcess.Id
    }
    [Environment]::SetEnvironmentVariable('ELYSIUMD_SOURCE', $previousSource, 'Process')
    [Environment]::SetEnvironmentVariable('ELYSIUMD_OPENWRT_BASELINE', $previousBaseline, 'Process')
    [Environment]::SetEnvironmentVariable('ELYSIUMD_BIND', $previousBind, 'Process')
  }
} finally {
  Pop-Location
}
