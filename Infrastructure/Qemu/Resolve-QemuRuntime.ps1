[CmdletBinding()]
param(
  [string]$RuntimePath
)

$ErrorActionPreference = 'Stop'
$projectRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$candidateDirectories = [System.Collections.Generic.List[string]]::new()
if ($RuntimePath) {
  $candidateDirectories.Add($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($RuntimePath))
}
if ($env:ELYSIUM_QEMU_HOME) {
  $candidateDirectories.Add($env:ELYSIUM_QEMU_HOME)
}
$command = Get-Command qemu-system-x86_64.exe -ErrorAction SilentlyContinue
if ($command) {
  $candidateDirectories.Add((Split-Path -Parent $command.Source))
}
$candidateDirectories.Add((Join-Path $projectRoot '.tmp\qemu\runtime'))
$candidateDirectories.Add((Join-Path $env:ProgramFiles 'qemu'))
if (${env:ProgramFiles(x86)}) {
  $candidateDirectories.Add((Join-Path ${env:ProgramFiles(x86)} 'qemu'))
}

foreach ($candidateDirectory in @($candidateDirectories | Select-Object -Unique)) {
  $qemuPath = Join-Path $candidateDirectory 'qemu-system-x86_64.exe'
  if (-not (Test-Path -LiteralPath $qemuPath -PathType Leaf)) {
    continue
  }
  $firmwareCandidates = @(
    (Join-Path $candidateDirectory 'share\edk2-x86_64-code.fd'),
    (Join-Path $candidateDirectory 'share\qemu\edk2-x86_64-code.fd'),
    (Join-Path (Split-Path -Parent $candidateDirectory) 'share\qemu\edk2-x86_64-code.fd')
  )
  $firmwarePath = $firmwareCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
  $qemuImgPath = Join-Path $candidateDirectory 'qemu-img.exe'
  return [pscustomobject]@{
    Directory = $candidateDirectory
    Qemu = $qemuPath
    QemuImg = if (Test-Path -LiteralPath $qemuImgPath -PathType Leaf) { $qemuImgPath } else { $null }
    Firmware = $firmwarePath
  }
}
