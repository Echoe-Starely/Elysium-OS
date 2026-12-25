[CmdletBinding(DefaultParameterSetName='New')]
param(
  [Parameter(ParameterSetName='New',Mandatory)][string]$BackupTestBinaryPath,
  [Parameter(ParameterSetName='New')][string[]]$Cases = @('sigsys','trace-output','output-limit','native-timeout','memory-oom','postCommit','upgrade-success','install','upgrade-worker','removal'),
  [Parameter(ParameterSetName='New')][string]$RuntimePath,
  [Parameter(ParameterSetName='Resume',Mandatory)][Parameter(ParameterSetName='Inspect',Mandatory)][string]$ResumePath,
  [Parameter(ParameterSetName='Inspect',Mandatory)][switch]$Inspect
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PackageMatrix.psm1') -Force -DisableNameChecking
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
Set-Location -LiteralPath $root
if (-not $Inspect) {
  . (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
  Assert-QemuArtifactBudget -ProjectRoot $root | Out-Null
}
$matrixRoot = Assert-MatrixPath $root (Join-Path $root '.tmp/qemu/package-matrix')
$directory = $null
$lock = $null
$state = $null
$recordedFailure = $false
function Add-QueueLedger([string]$Status, [string]$Detail) {
  $text = "`n`n### $(Get-Date -Format yyyy-MM-dd) 一次性QEMU包矩阵`n`n正式$Status；队列$directory；$Detail；仅验证工具记录，不授予产品包写入权限。`n"
  [IO.File]::AppendAllText((Join-Path $matrixRoot 'runs.log'), $text, [Text.UTF8Encoding]::new($false))
}
function Show-Queue([string]$Status, [bool]$Verified) {
  $passed = @($state.cases | Where-Object { $label=$_; @($state.attempts | Where-Object { $_.case -ceq $label -and $_.status -ceq 'PASS' }).Count -gt 0 }).Count
  [ordered]@{status=$Status;scope='disposablePackageMatrixOnly';queuePath=$directory;savedStatus=$state.status;passed=$passed;total=@($state.cases).Count;attempts=@($state.attempts).Count;inputsVerifiedThisInvocation=$Verified;canExecute=$false} | ConvertTo-Json -Compress
}
try {
  if ($ResumePath) {
    $directory = Assert-MatrixPath $matrixRoot ([IO.Path]::GetFullPath($ResumePath, $root))
    $state = Open-MatrixState $directory
    Assert-MatrixCases @($state.cases)
    if ($Inspect) { Show-Queue 'INSPECTED' $false; return }
  }
  [IO.Directory]::CreateDirectory($matrixRoot) | Out-Null
  $lockPath = Assert-MatrixPath $matrixRoot (Join-Path $matrixRoot 'controller.lock')
  $lock = [IO.File]::Open($lockPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
  Assert-NoMatrixQemu
  if ($ResumePath) {
    $inputs = Get-MatrixInputs $root $state.backupTestBinaryPath $state.runtimePath
    Assert-MatrixInputs $state.inputs $inputs
    if ((Get-MatrixHash (Join-Path $directory 'frozen.json')) -cne $state.frozenManifestSha256) { throw 'Frozen matrix manifest changed.' }
    foreach ($entry in (Read-MatrixJson (Join-Path $directory 'frozen.json')).GetEnumerator()) {
      $path = Assert-MatrixPath (Join-Path $directory 'frozen') (Join-Path (Join-Path $directory 'frozen') $entry.Key)
      if ((Get-MatrixHash $path) -cne $entry.Value) { throw 'Frozen matrix input bytes changed.' }
    }
    foreach ($attempt in $state.attempts) {
      Assert-MatrixCases @($attempt.case)
      if ($state.cases -cnotcontains $attempt.case) { throw 'Matrix attempt is outside its original case selection.' }
      if ($attempt.status -ceq 'FAIL') { throw 'This queue contains a failure. Preserve it and start a new queue after correction.' }
      if ($attempt.status -ceq 'PASS') {
        $hash = Assert-MatrixResult $root $attempt.evidence $attempt.case $inputs
        $logPath = Assert-MatrixPath $directory (Join-Path $directory $attempt.log)
        if ($hash -cne $attempt.resultSha256 -or (Get-MatrixHash $logPath) -cne $attempt.logSha256) { throw 'A completed matrix receipt or log changed.' }
      } elseif ($attempt.status -ceq 'running') {
        # No controller lock holder or active QEMU exists. Do not continue old images.
        $attempt.status = 'interrupted'
        $attempt.finishedAt = (Get-Date).ToUniversalTime().ToString('o')
        $attempt.logSha256 = Get-MatrixHash (Assert-MatrixPath $directory (Join-Path $directory $attempt.log))
        $attempt.unclaimedEvidence = @(Get-MatrixEvidence $root | Where-Object { $attempt.beforeEvidence -cnotcontains $_ })
        $state.status = 'interrupted'
        Save-MatrixState $directory $state
        Add-QueueLedger 'interrupted' "旧$($attempt.case)保留为中断，原日志$($attempt.log)与未认领证据保持；新尝试使用新镜像"
      } elseif ($attempt.status -cne 'interrupted') { throw 'Unknown matrix attempt state.' }
    }
  } else {
    Assert-MatrixCases @($Cases)
    $inputs = Get-MatrixInputs $root $BackupTestBinaryPath $RuntimePath
    $directory = Assert-MatrixPath $matrixRoot (Join-Path $matrixRoot ([guid]::NewGuid().ToString('N')))
    if (Test-Path -LiteralPath $directory) { throw 'Matrix directory already exists.' }
    [IO.Directory]::CreateDirectory($directory) | Out-Null
    $frozen = [ordered]@{}
    foreach ($name in $inputs.files.Keys) {
      if (!$name.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { continue }
      $relative = [IO.Path]::GetRelativePath($root, $name)
      if ($relative.StartsWith('.tmp/qemu/',[StringComparison]::OrdinalIgnoreCase) -or $relative.StartsWith('.tmp\qemu\',[StringComparison]::OrdinalIgnoreCase) -or $relative.StartsWith('.tmp/openwrt-dependencies/',[StringComparison]::OrdinalIgnoreCase) -or $relative.StartsWith('.tmp\openwrt-dependencies\',[StringComparison]::OrdinalIgnoreCase)) { continue }
      $target = Assert-MatrixPath $directory (Join-Path (Join-Path $directory 'frozen') $relative)
      [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
      [IO.File]::Copy($name, $target, $false)
      if ((Get-MatrixHash $target) -cne $inputs.files[$name]) { throw 'Matrix input changed while freezing.' }
      $frozen[$relative] = $inputs.files[$name]
    }
    Write-MatrixFile (Join-Path $directory 'frozen.json') ($frozen | ConvertTo-Json -Depth 4)
    $state = [ordered]@{schemaVersion=1;scope='disposablePackageMatrixOnly';status='pending';revision=0;parentRevision=0;previousSha256=$null;updatedAt=$null;cases=@($Cases);attempts=@();inputs=$inputs;backupTestBinaryPath=$inputs.backupTestBinaryPath;runtimePath=$inputs.runtimePath;frozenManifestSha256=(Get-MatrixHash (Join-Path $directory 'frozen.json'));canExecute=$false}
    Save-MatrixState $directory $state
  }
  foreach ($case in $state.cases) {
    if (@($state.attempts | Where-Object { $_.case -ceq $case -and $_.status -ceq 'PASS' }).Count) { continue }
    if (@($state.attempts).Count -ge 128) { throw 'Matrix attempt bound reached.' }
    Assert-NoMatrixQemu
    Assert-MatrixInputs $state.inputs (Get-MatrixInputs $root $state.backupTestBinaryPath $state.runtimePath)
    $recipe = Get-MatrixRecipe $case $state.backupTestBinaryPath $state.runtimePath
    $logName = 'attempt-{0:D3}-{1}-{2}.log' -f (1 + @($state.attempts).Count), $case, [guid]::NewGuid().ToString('N')
    $logPath = Assert-MatrixPath $directory (Join-Path $directory $logName)
    $stream = [IO.File]::Open($logPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
    $writer = [IO.StreamWriter]::new($stream, [Text.UTF8Encoding]::new($false))
    $writer.AutoFlush = $true
    $attempt = [ordered]@{case=$case;status='running';startedAt=(Get-Date).ToUniversalTime().ToString('o');finishedAt=$null;log=$logName;logSha256=$null;beforeEvidence=@(Get-MatrixEvidence $root);unclaimedEvidence=@();evidence=$null;resultSha256=$null;error=$null}
    $state.attempts = @($state.attempts) + @($attempt)
    $state.status = 'running'
    Save-MatrixState $directory $state
    $failure = $null
    try {
      $driver = Join-Path $PSScriptRoot $recipe.driver
      $options = $recipe.options
      & $driver @options *>&1 | ForEach-Object { $writer.WriteLine(($_ | Out-String).TrimEnd()) }
    } catch { $failure = $_; $writer.WriteLine(($_ | Out-String).TrimEnd()) }
    finally { $writer.Dispose() }
    $attempt.finishedAt = (Get-Date).ToUniversalTime().ToString('o')
    $attempt.logSha256 = Get-MatrixHash $logPath
    $attempt.unclaimedEvidence = @(Get-MatrixEvidence $root | Where-Object { $attempt.beforeEvidence -cnotcontains $_ })
    try {
      if ($failure) { throw $failure }
      Assert-NoMatrixQemu
      Assert-MatrixInputs $state.inputs (Get-MatrixInputs $root $state.backupTestBinaryPath $state.runtimePath)
      if ($attempt.unclaimedEvidence.Count -ne 1) { throw 'Expected one unambiguous new evidence directory.' }
      $attempt.evidence = $attempt.unclaimedEvidence[0]
      $attempt.resultSha256 = Assert-MatrixResult $root $attempt.evidence $case $state.inputs
      $attempt.status = 'PASS'
      $state.status = 'running'
    } catch {
      $attempt.status = 'FAIL'
      $attempt.error = $_.Exception.Message
      $state.status = 'FAIL'
      $recordedFailure = $true
    }
    Save-MatrixState $directory $state
    Add-QueueLedger $attempt.status "$case；原日志$logName；证据$($attempt.unclaimedEvidence -join ',')；$($attempt.error)"
    if ($recordedFailure) { Show-Queue 'FAIL' $false; exit 1 }
  }
  if ($state.status -cne 'PASS') { $state.status='PASS'; Save-MatrixState $directory $state }
  Add-QueueLedger 'PASS' '已核对原输入及逐组结果/日志摘要；已有PASS只跳过，不增加产品运行次数'
  Show-Queue 'PASS' $true
} catch {
  if (!$Inspect -and $lock) { Add-QueueLedger 'blocked' $_.Exception.Message }
  [ordered]@{status='REFUSED';scope='disposablePackageMatrixOnly';queuePath=$directory;error=$_.Exception.Message;canExecute=$false} | ConvertTo-Json -Compress
  exit 1
} finally { if ($lock) { $lock.Dispose() } }
