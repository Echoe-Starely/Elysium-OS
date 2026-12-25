# Trusted host validation bookkeeping, never a package execution permission.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-MatrixHash([string]$Path) {
  (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Assert-MatrixPath([string]$Root, [string]$Path) {
  $rootPath = [IO.Path]::GetFullPath($Root).TrimEnd('\','/')
  $full = [IO.Path]::GetFullPath($Path)
  if (!$full.StartsWith($rootPath + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw 'Matrix path escaped its private root.' }
  $cursor = $full
  while ($cursor -ne $rootPath) {
    if ((Test-Path -LiteralPath $cursor) -and ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Matrix reparse paths are refused.' }
    $cursor = Split-Path -Parent $cursor
  }
  return $full
}
function Read-MatrixJson([string]$Path, [long]$MaximumBytes = 4194304) {
  $item = Get-Item -LiteralPath $Path -Force
  if ($item.PSIsContainer -or $item.Length -gt $MaximumBytes -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Invalid matrix JSON file.' }
  Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable
}
function Write-MatrixFile([string]$Path, [string]$Text) {
  $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
  try {
    $bytes = [Text.UTF8Encoding]::new($false).GetBytes($Text)
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Flush($true)
  } finally { $stream.Dispose() }
}
function Save-MatrixState([string]$Directory, [System.Collections.IDictionary]$State) {
  $history = Join-Path $Directory 'history'
  [IO.Directory]::CreateDirectory($history) | Out-Null
  $revisions = @(Get-ChildItem -LiteralPath $history -File | Where-Object Name -match '^\d{6}\.json$' | ForEach-Object { [int]$_.BaseName })
  $next = if ($revisions.Count) { 1 + ($revisions | Measure-Object -Maximum).Maximum } else { 1 }
  if ($next -gt 512) { throw 'Matrix history is full; preserve it and create a new queue.' }
  $State.parentRevision = $State.revision
  $State.previousSha256 = if ($State.revision) { Get-MatrixHash (Join-Path $history ('{0:D6}.json' -f [int]$State.revision)) } else { $null }
  $State.revision = [int]$next
  $State.updatedAt = (Get-Date).ToUniversalTime().ToString('o')
  $text = $State | ConvertTo-Json -Depth 40
  Write-MatrixFile (Join-Path $history ('{0:D6}.json' -f [int]$next)) $text
  $temporary = Join-Path $Directory ('state-next-' + [guid]::NewGuid().ToString('N') + '.json')
  Write-MatrixFile $temporary $text
  # An interruption before this replacement leaves the preceding state readable.
  # Orphan revisions and temporary files remain evidence and are never overwritten.
  [IO.File]::Move($temporary, (Join-Path $Directory 'state.json'), $true)
}
function Open-MatrixState([string]$Directory) {
  $path = Assert-MatrixPath $Directory (Join-Path $Directory 'state.json')
  $state = Read-MatrixJson $path
  foreach ($key in @('schemaVersion','scope','revision','parentRevision','previousSha256','cases','attempts','inputs','backupTestBinaryPath','runtimePath','status')) {
    if (!$state.Contains($key)) { throw "Matrix state lacks $key." }
  }
  if ($state.schemaVersion -ne 1 -or $state.scope -cne 'disposablePackageMatrixOnly' -or @($state.cases).Count -lt 1 -or @($state.cases).Count -gt 10 -or @($state.attempts).Count -gt 128) { throw 'Invalid matrix state bounds.' }
  $revision = [int]$state.revision
  $expected = Get-MatrixHash $path
  $visited = 0
  while ($revision) {
    if ($revision -lt 1 -or $revision -gt 512 -or ++$visited -gt 512) { throw 'Invalid matrix history chain.' }
    $record = Assert-MatrixPath $Directory (Join-Path $Directory ('history/{0:D6}.json' -f $revision))
    if ((Get-MatrixHash $record) -cne $expected) { throw 'Matrix history bytes changed.' }
    $entry = Read-MatrixJson $record
    if ($entry.revision -ne $revision -or $entry.parentRevision -ge $revision) { throw 'Invalid matrix history predecessor.' }
    $revision = [int]$entry.parentRevision
    $expected = $entry.previousSha256
  }
  if ($null -ne $expected) { throw 'Invalid initial matrix history.' }
  return $state
}
function Get-MatrixCases {
  @('sigsys','trace-output','output-limit','native-timeout','memory-oom','postCommit','upgrade-success','install','upgrade-worker','removal')
}
function Assert-MatrixCases([object[]]$Cases) {
  $known = @(Get-MatrixCases)
  if (!$Cases.Count -or $Cases.Count -gt 10 -or @($Cases | Select-Object -Unique).Count -ne $Cases.Count) { throw 'Invalid or duplicate matrix cases.' }
  foreach ($case in $Cases) { if ($known -cnotcontains $case) { throw 'Unknown matrix case.' } }
}
function Get-MatrixRecipe([string]$Case, [string]$Backup, [string]$RuntimePath) {
  Assert-MatrixCases @($Case)
  if ($Case -ceq 'removal') {
    return @{driver='Test-QemuPackageIsolation.ps1';options=@{RuntimePath=$RuntimePath;ValidateCandidate=$true;ValidateRemoval=$true;ValidateRemovalRecovery=$true;CandidatePowerCut=$true;ValidateServices=$true;ValidateOwnedCandidate=$true;ValidateDurableCandidate=$true;ValidateReservedStorage=$true;ValidateFixedProductEntry=$true};kind='isolation'}
  }
  $options = @{RuntimePath=$RuntimePath;ValidatePreflight=$true;ValidateJournal=$true;ValidateArtifacts=$true;ValidateConfiguredLaunch=$true;BackupTestBinaryPath=$Backup}
  $faults = @{'sigsys'='sigsys';'trace-output'='traceOutput';'output-limit'='outputLimit';'native-timeout'='nativeTimeout';'memory-oom'='memoryOom';'postCommit'='postCommit'}
  if ($faults.ContainsKey($Case)) { $options.ConfiguredHookFault = $faults[$Case] }
  if ($Case.StartsWith('upgrade-')) { $options.ValidateConfiguredUpgrade = $true }
  if ($Case -ceq 'upgrade-worker') { $options.ConfiguredFault = 'worker' }
  return @{driver='Test-QemuPackageInventory.ps1';options=$options;kind='inventory'}
}
function Assert-NoMatrixQemu {
  # Deliberately conservative. Never signal a process by a saved PID.
  if (Get-Process -Name qemu-system-x86_64 -ErrorAction SilentlyContinue) { throw 'A QEMU process is active; wait for its original owner to finish cleanup before continuing.' }
}
function Get-MatrixInputs([string]$Root, [string]$Backup, [string]$RuntimePath) {
  $backupPath = Assert-MatrixPath (Join-Path $Root 'target') ([IO.Path]::GetFullPath($Backup, $Root))
  if (!(Test-Path -LiteralPath $backupPath -PathType Leaf)) { throw 'The original Linux library test binary is required.' }
  $runtime = & (Join-Path $Root 'Infrastructure/Qemu/Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
  if (!$runtime -or !$runtime.Qemu -or !$runtime.QemuImg -or !$runtime.Firmware) { throw 'A complete QEMU runtime is required.' }
  if ($RuntimePath -and [IO.Path]::GetFullPath($runtime.Directory) -cne [IO.Path]::GetFullPath($RuntimePath)) { throw 'The pinned QEMU runtime changed or disappeared.' }
  $baseline = Read-MatrixJson (Join-Path $Root 'Infrastructure/Qemu/m0-n5105.json')
  $profilePath = [IO.Path]::GetFullPath((Join-Path (Join-Path $Root 'Infrastructure/Qemu') $baseline.profile))
  $platformProfile = Read-MatrixJson $profilePath
  $image = Join-Path $Root ('.tmp/qemu/images/' + ($platformProfile.buildBaseline.artifacts[$baseline.disk.artifact].filename -replace '\.gz$', ''))
  $paths = [Collections.Generic.SortedSet[string]]::new([StringComparer]::Ordinal)
  foreach ($name in @('Cargo.toml','Cargo.lock','.tmp/openwrt-artifacts/x86_64/elysiumd','target/x86_64-unknown-linux-musl/release/elysiumd','target/x86_64-unknown-linux-musl/release/examples/package-service-probe','target/x86_64-unknown-linux-musl/release/examples/package-isolation-probe')) { $null = $paths.Add([IO.Path]::GetFullPath((Join-Path $Root $name))) }
  $null = $paths.Add($backupPath)
  $null = $paths.Add([IO.Path]::GetFullPath($image))
  foreach ($name in @('Infrastructure/Qemu','crates/elysiumd','platform/openwrt','vendor/tar')) {
    $directory = Join-Path $Root $name
    if (!(Test-Path -LiteralPath $directory -PathType Container)) {
      if ($name -ceq 'vendor/tar') { continue }
      throw "Missing matrix source directory: $name"
    }
    foreach ($file in Get-ChildItem -LiteralPath $directory -File -Recurse) {
      if ($file.Extension -in @('.rs','.ps1','.psm1','.py','.json','.sh','.toml')) { $null = $paths.Add($file.FullName) }
    }
  }
  foreach ($directory in @((Join-Path $Root '.tmp/openwrt-dependencies/multi-uplink'),(Join-Path $Root '.tmp/openwrt-artifacts'),$runtime.Directory)) {
    if (!(Test-Path -LiteralPath $directory -PathType Container)) { throw 'Missing frozen dependency or runtime directory.' }
    foreach ($file in Get-ChildItem -LiteralPath $directory -File -Recurse) { $null = $paths.Add($file.FullName) }
  }
  if ($paths.Count -gt 8192) { throw 'Matrix input inventory exceeds its bound.' }
  $files = [ordered]@{}
  foreach ($path in $paths) {
    $file = Get-Item -LiteralPath $path -Force
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Matrix input must be an ordinary file.' }
    $files[$path] = Get-MatrixHash $path
  }
  return @{files=$files;runtimePath=[IO.Path]::GetFullPath($runtime.Directory);backupTestBinaryPath=$backupPath;imagePath=[IO.Path]::GetFullPath($image)}
}
function Assert-MatrixInputs([System.Collections.IDictionary]$Expected, [System.Collections.IDictionary]$Actual) {
  if ($Expected.files.Count -ne $Actual.files.Count -or $Expected.runtimePath -cne $Actual.runtimePath -or $Expected.backupTestBinaryPath -cne $Actual.backupTestBinaryPath -or $Expected.imagePath -cne $Actual.imagePath) { throw 'Matrix input inventory changed; preserve this queue and start a new one.' }
  foreach ($name in $Expected.files.Keys) { if (!$Actual.files.Contains($name) -or $Expected.files[$name] -cne $Actual.files[$name]) { throw "Matrix input bytes changed: $name" } }
}
function Get-MatrixEvidence([string]$Root) {
  $directory = Join-Path $Root '.tmp/qemu/evidence'
  if (Test-Path -LiteralPath $directory) {
    Get-ChildItem -LiteralPath $directory -Directory | Where-Object Name -match '^package-(inventory|isolation)-\d{8}-\d{6}$' | Select-Object -ExpandProperty Name
  }
}
function Assert-MatrixResult([string]$Root, [string]$Evidence, [string]$Case, [System.Collections.IDictionary]$Inputs) {
  $kind = if ($Case -ceq 'removal') { 'isolation' } else { 'inventory' }
  if ($Evidence -cnotmatch ('^package-' + $kind + '-\d{8}-\d{6}$')) { throw 'Matrix result has the wrong evidence kind.' }
  $directory = Assert-MatrixPath (Join-Path $Root '.tmp/qemu/evidence') (Join-Path (Join-Path $Root '.tmp/qemu/evidence') $Evidence)
  $path = Assert-MatrixPath $directory (Join-Path $directory 'result.json')
  $result = Read-MatrixJson $path 16777216
  if ($result.status -cne 'PASS') { throw 'The original driver did not pass.' }
  $main = $Inputs.files[(Join-Path $Root 'target/x86_64-unknown-linux-musl/release/elysiumd')]
  $image = $Inputs.files[$Inputs.imagePath]
  if ($kind -ceq 'inventory') {
    if (!$result.temporarySnapshot -or !$result.networksRestricted -or !$result.baseImageUnmodified -or $result.baseImageHashBefore -cne $image -or $result.baseImageHashAfter -cne $image -or $result.binarySha256 -cne $main -or $result.facts.serviceProbeSha256 -cne $Inputs.files[(Join-Path $Root 'target/x86_64-unknown-linux-musl/release/examples/package-service-probe')] -or $result.facts.backupTestBinarySha256 -cne $Inputs.files[$Inputs.backupTestBinaryPath]) { throw 'Matrix inventory result lost its original input identity.' }
  } else {
    if ($result.baseImageSha256Before -cne $image -or $result.baseImageSha256After -cne $image -or $result.probeSha256 -cne $Inputs.files[(Join-Path $Root 'target/x86_64-unknown-linux-musl/release/examples/package-isolation-probe')] -or $result.facts.productStartupSha256 -cne $main -or !$result.facts.fixedProductEntrypoints) { throw 'Matrix removal result lost its original input identity.' }
  }
  return Get-MatrixHash $path
}

Export-ModuleMember -Function Get-MatrixHash,Assert-MatrixPath,Read-MatrixJson,Write-MatrixFile,Save-MatrixState,Open-MatrixState,Get-MatrixCases,Assert-MatrixCases,Get-MatrixRecipe,Assert-NoMatrixQemu,Get-MatrixInputs,Assert-MatrixInputs,Get-MatrixEvidence,Assert-MatrixResult
