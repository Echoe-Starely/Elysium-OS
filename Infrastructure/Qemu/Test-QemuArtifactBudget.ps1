[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
$testParent = Join-Path $projectRoot '.tmp/qemu-budget-tests'
$testRoot = Join-Path $testParent ([Guid]::NewGuid().ToString('N'))
$createdFiles = [Collections.Generic.List[string]]::new()
$createdDirectories = [Collections.Generic.List[string]]::new()
$createdJunctions = [Collections.Generic.List[string]]::new()
$checks = [Collections.Generic.List[object]]::new()
function Assert-OwnedBudgetTestPath([string]$Path) {
  $full = [IO.Path]::GetFullPath($Path)
  if (-not $full.StartsWith($testRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase) -and $full -ne $testRoot) { throw 'Test path outside owned root' }
  return $full
}
function New-BudgetTestDirectory([string]$Path) {
  $full = Assert-OwnedBudgetTestPath $Path
  if (Test-Path -LiteralPath $full) { return $full }
  $parent = [IO.Path]::GetDirectoryName($full)
  if ($full -ne $testRoot) { $null = New-BudgetTestDirectory $parent }
  [void][IO.Directory]::CreateDirectory($full)
  $createdDirectories.Add($full)
  return $full
}
function Write-BudgetTestFile([string]$Path, [byte[]]$Bytes) {
  $full = Assert-OwnedBudgetTestPath $Path
  $stream = [IO.File]::Open($full, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
  try { $stream.Write($Bytes, 0, $Bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
  $createdFiles.Add($full)
}
function Expect-BudgetRefusal([string]$Name, [string]$Id, [scriptblock]$Action) {
  $failure = $null
  try { & $Action | Out-Null } catch { $failure = $_ }
  if (-not $failure -or -not $failure.FullyQualifiedErrorId.StartsWith($Id, [StringComparison]::Ordinal)) { throw "Unexpected refusal for ${Name}: $failure" }
  $checks.Add(@{name=$Name;status='PASS';errorId=$failure.FullyQualifiedErrorId})
}
# Fresh ordinary workspace paths only; cleanup never follows a junction.
$cursor = $testParent
while ($cursor.StartsWith($projectRoot, [StringComparison]::OrdinalIgnoreCase)) {
  if (Test-Path -LiteralPath $cursor) {
    if ((Get-Item -LiteralPath $cursor -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked test ancestor refused' }
  }
  if ($cursor -eq $projectRoot) { break }
  $cursor = [IO.Path]::GetDirectoryName($cursor)
}
[void][IO.Directory]::CreateDirectory($testParent)
try {
  $null = New-BudgetTestDirectory $testRoot
  $fixture = New-BudgetTestDirectory (Join-Path $testRoot 'project')
  $empty = Assert-QemuArtifactBudget -ProjectRoot $fixture -MaximumEvidenceBytes 0 -MinimumFreeBytes 0
  if ($empty.Files -ne 0 -or $empty.AllocatedBytes -ne 0 -or (Test-Path -LiteralPath (Join-Path $fixture '.tmp'))) { throw 'Missing evidence check created or counted data' }
  $checks.Add(@{name='missingEvidenceIsReadOnly';status='PASS'})
  $evidence = New-BudgetTestDirectory (Join-Path $fixture '.tmp/qemu/evidence')
  $dataPath = Join-Path $evidence 'random.bin'
  $sampleBytes = [byte[]]::new(65536)
  $random = [Security.Cryptography.RandomNumberGenerator]::Create()
  try { $random.GetBytes($sampleBytes) } finally { $random.Dispose() }
  Write-BudgetTestFile $dataPath $sampleBytes
  $dataHash = (Get-FileHash -LiteralPath $dataPath).Hash
  $sparsePath = Join-Path $evidence 'sparse.raw'
  Write-BudgetTestFile $sparsePath ([byte[]]::new(0))
  & fsutil.exe sparse setflag $sparsePath | Out-Null
  if ($LASTEXITCODE -ne 0) { throw 'Could not create owned sparse fixture' }
  $stream = [IO.File]::Open($sparsePath, [IO.FileMode]::Open, [IO.FileAccess]::Write)
  try { $stream.SetLength(512MB); $stream.Flush($true) } finally { $stream.Dispose() }
  $actual = Assert-QemuArtifactBudget -ProjectRoot $fixture -MaximumEvidenceBytes 1MB -MinimumFreeBytes 0
  if ($actual.LogicalBytes -lt 512MB -or $actual.AllocatedBytes -le 0 -or $actual.AllocatedBytes -ge 1MB -or $actual.Files -ne 2 -or -not $actual.SnapshotOnly -or $actual.EvidenceDeleted) { throw 'Sparse fixture was not counted by physical allocation' }
  $checks.Add(@{name='sparseLogical512MiBFitsPhysical1MiB';status='PASS';logicalBytes=$actual.LogicalBytes;allocatedBytes=$actual.AllocatedBytes})
  $exact = Assert-QemuArtifactBudget -ProjectRoot $fixture -MaximumEvidenceBytes $actual.AllocatedBytes -MinimumFreeBytes 0
  if ($exact.AllocatedBytes -ne $actual.AllocatedBytes) { throw 'Exact limit changed' }
  $checks.Add(@{name='exactAllocationLimitAllowed';status='PASS'})
  Expect-BudgetRefusal 'oneByteOverLimitRefused' 'Elysium.QemuBudget.EvidenceLimit' { Assert-QemuArtifactBudget -ProjectRoot $fixture -MaximumEvidenceBytes ($actual.AllocatedBytes - 1) -MinimumFreeBytes 0 }
  $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($fixture))
  Expect-BudgetRefusal 'insufficientDriveSpaceRefused' 'Elysium.QemuBudget.FreeSpace' { Assert-QemuArtifactBudget -ProjectRoot $fixture -MaximumEvidenceBytes 1MB -MinimumFreeBytes ($drive.TotalSize + 1) }
  $outside = New-BudgetTestDirectory (Join-Path $testRoot 'outside')
  $sentinel = Join-Path $outside 'sentinel.bin'
  Write-BudgetTestFile $sentinel ([Text.Encoding]::UTF8.GetBytes('owned outside sentinel'))
  $sentinelHash = (Get-FileHash -LiteralPath $sentinel).Hash
  $junction = Assert-OwnedBudgetTestPath (Join-Path $evidence 'linked')
  New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
  $createdJunctions.Add($junction)
  Expect-BudgetRefusal 'childJunctionRefused' 'Elysium.QemuBudget.ReparsePoint' { Assert-QemuArtifactBudget -ProjectRoot $fixture -MaximumEvidenceBytes 1MB -MinimumFreeBytes 0 }
  $fakeInfrastructure = New-BudgetTestDirectory (Join-Path $fixture 'Infrastructure/Qemu')
  foreach ($name in @('QemuArtifactBudget.ps1','Test-QemuPackageInventory.ps1')) {
    Write-BudgetTestFile (Join-Path $fakeInfrastructure $name) ([IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $name)))
  }
  Expect-BudgetRefusal 'inventoryEntryRefusesBeforeMissingBaselineOrImageCreation' 'Elysium.QemuBudget.ReparsePoint' { & (Join-Path $fakeInfrastructure 'Test-QemuPackageInventory.ps1') }
  if (Test-Path -LiteralPath (Join-Path $fakeInfrastructure 'm0-n5105.json')) { throw 'Fake baseline unexpectedly exists' }
  if (@(Get-ChildItem -LiteralPath $evidence -Directory | Where-Object Name -Like 'package-*').Count) { throw 'Rejected entry created a case' }
  [IO.Directory]::Delete($junction, $false)
  $createdJunctions.Remove($junction) | Out-Null
  $linkedFixture = New-BudgetTestDirectory (Join-Path $testRoot 'linked-project')
  $linkedParent = New-BudgetTestDirectory (Join-Path $linkedFixture '.tmp/qemu')
  $linkedEvidence = Assert-OwnedBudgetTestPath (Join-Path $linkedParent 'evidence')
  New-Item -ItemType Junction -Path $linkedEvidence -Target $outside | Out-Null
  $createdJunctions.Add($linkedEvidence)
  Expect-BudgetRefusal 'evidenceRootJunctionRefused' 'Elysium.QemuBudget.ReparsePoint' { Assert-QemuArtifactBudget -ProjectRoot $linkedFixture -MaximumEvidenceBytes 1MB -MinimumFreeBytes 0 }
  $fileFixture = New-BudgetTestDirectory (Join-Path $testRoot 'file-project')
  $fileParent = New-BudgetTestDirectory (Join-Path $fileFixture '.tmp/qemu')
  Write-BudgetTestFile (Join-Path $fileParent 'evidence') ([byte[]]::new(0))
  Expect-BudgetRefusal 'ordinaryFileCannotBeEvidenceRoot' 'Elysium.QemuBudget.ReparsePoint' { Assert-QemuArtifactBudget -ProjectRoot $fileFixture -MaximumEvidenceBytes 1MB -MinimumFreeBytes 0 }
  if ((Get-FileHash -LiteralPath $dataPath).Hash -ne $dataHash -or (Get-FileHash -LiteralPath $sentinel).Hash -ne $sentinelHash -or (Get-Item -LiteralPath $sparsePath).Length -ne 512MB) { throw 'Preflight modified fixture data' }
  $checks.Add(@{name='passingAndRefusedChecksLeaveDataUnmodified';status='PASS'})
  $entryPoints = @(Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter '*.ps1' | Where-Object { $_.Name -ne 'Test-QemuArtifactBudget.ps1' -and ((Get-Content -LiteralPath $_.FullName -Raw) -match 'Start-Process.+\$runtime\.Qemu|& \$runtime\.Qemu @arguments|SetLength\(' -or $_.Name -eq 'Test-QemuPackageMatrix.ps1') })
  if ($entryPoints.Count -ne 17) { throw "Unexpected entry point inventory: $($entryPoints.Count)" }
  foreach ($entry in $entryPoints) {
    $errors=$null;$tokens=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($entry.FullName,[ref]$tokens,[ref]$errors)
    if ($errors) { throw ($errors|Out-String) }
    $calls=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq 'Assert-QemuArtifactBudget'},$true))
    if ($calls.Count -ne 1) { throw "Missing or duplicate budget call: $($entry.Name)" }
    $text = Get-Content -LiteralPath $entry.FullName -Raw
    if ($entry.Name -eq 'Start-QemuBaseline.ps1' -and $calls[0].Extent.StartOffset -le $text.IndexOf('if ($ShowCommand)')) { throw 'Command preview must return before budget gate' }
    if ($entry.Name -eq 'Test-QemuPackageMatrix.ps1') {
      $ancestor = $calls[0].Parent
      while ($ancestor -and $ancestor -isnot [Management.Automation.Language.IfStatementAst]) { $ancestor = $ancestor.Parent }
      if (-not $ancestor -or $ancestor.Clauses[0].Item1.Extent.Text -ne '-not $Inspect' -or $calls[0].Extent.StartOffset -ge $text.IndexOf('try {')) { throw 'Matrix preflight must skip Inspect and precede mutable queue handling' }
    }
  }
  $checks.Add(@{name='all17LaunchAllocationEntriesHaveOneGate';status='PASS';entryPoints=@($entryPoints.Name)})
  [pscustomobject]@{status='PASS';scope='windowsQemuBudgetTestsOnly';checks=@($checks);count=$checks.Count;ordinarySampleBytes=65536;sparseLogicalBytes=512MB;syntheticQemuStarted=$false;productModified=$false} | ConvertTo-Json -Depth 6
} finally {
  foreach ($link in $createdJunctions) {
    $full = Assert-OwnedBudgetTestPath $link
    if ((Get-Item -LiteralPath $full -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { [IO.Directory]::Delete($full, $false) }
  }
  foreach ($file in $createdFiles) { Remove-Item -LiteralPath (Assert-OwnedBudgetTestPath $file) -Force }
  for ($i=$createdDirectories.Count-1;$i -ge 0;$i--) {
    $full=Assert-OwnedBudgetTestPath $createdDirectories[$i]
    if ([IO.Directory]::EnumerateFileSystemEntries($full).GetEnumerator().MoveNext()) { throw 'Unexpected fixture residue; refuse recursive deletion' }
    [IO.Directory]::Delete($full, $false)
  }
}
