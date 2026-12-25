# Windows-host development preflight, not a reservation or deletion policy.
function Assert-QemuArtifactBudget {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$ProjectRoot,
    [ValidateRange(0,[long]::MaxValue)][long]$MaximumEvidenceBytes = 20GB,
    [ValidateRange(0,[long]::MaxValue)][long]$MinimumFreeBytes = 10GB
  )
  if (-not [OperatingSystem]::IsWindows()) {
    $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
      [PlatformNotSupportedException]::new('QEMU Windows-host allocation checks require Windows.'),
      'Elysium.QemuBudget.UnsupportedHost', [Management.Automation.ErrorCategory]::NotImplemented, $ProjectRoot))
  }
  if (-not ('Elysium.QemuArtifactAllocationV1' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
namespace Elysium {
  public static class QemuArtifactAllocationV1 {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern uint GetCompressedFileSizeW(string path, out uint high);
    public static long Bytes(string path) {
      uint high;
      uint low = GetCompressedFileSizeW(path, out high);
      int error = Marshal.GetLastWin32Error();
      if (low == UInt32.MaxValue && error != 0)
        throw new IOException("Cannot measure QEMU artifact allocation: " + path,
          new System.ComponentModel.Win32Exception(error));
      return checked((long)(((ulong)high << 32) | low));
    }
  }
}
'@
  }
  $projectPath = [IO.Path]::GetFullPath($ProjectRoot)
  $driveRoot = [IO.Path]::GetPathRoot($projectPath)
  $cursor = $projectPath
  while ($cursor) {
    $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
        [IO.IOException]::new('QEMU artifact budget refuses linked or non-directory roots.'),
        'Elysium.QemuBudget.ReparsePoint', [Management.Automation.ErrorCategory]::InvalidData, $cursor))
    }
    if ($cursor.TrimEnd([IO.Path]::DirectorySeparatorChar) -eq $driveRoot.TrimEnd([IO.Path]::DirectorySeparatorChar)) { break }
    $cursor = [IO.Path]::GetDirectoryName($cursor)
  }
  $drive = [IO.DriveInfo]::new($driveRoot)
  $freeBytes = $drive.AvailableFreeSpace
  if ($freeBytes -lt $MinimumFreeBytes) {
    $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
      [IO.IOException]::new("QEMU requires at least $MinimumFreeBytes free bytes before creating test images; available: $freeBytes."),
      'Elysium.QemuBudget.FreeSpace', [Management.Automation.ErrorCategory]::ResourceUnavailable, $driveRoot))
  }
  $artifactRoot = $projectPath
  $exists = $true
  foreach ($part in @('.tmp','qemu','evidence')) {
    $artifactRoot = Join-Path $artifactRoot $part
    if (-not $exists) { continue }
    try { $item = Get-Item -LiteralPath $artifactRoot -Force -ErrorAction Stop }
    catch {
      if ($_.CategoryInfo.Category -eq [Management.Automation.ErrorCategory]::ObjectNotFound) {
        $exists = $false
        continue
      }
      throw
    }
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
        [IO.IOException]::new('QEMU artifact budget refuses linked or non-directory evidence roots.'),
        'Elysium.QemuBudget.ReparsePoint', [Management.Automation.ErrorCategory]::InvalidData, $artifactRoot))
    }
  }
  $allocatedBytes = 0L
  $logicalBytes = 0L
  $files = 0L
  $entries = 0L
  $pending = [Collections.Generic.Stack[string]]::new()
  if ($exists) { $pending.Push($artifactRoot) }
  while ($pending.Count) {
    $directory = $pending.Pop()
    foreach ($entry in Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) {
      $entries++
      if ($entries -gt 1000000) { throw 'QEMU artifact inventory exceeds one million entries; organize old evidence first.' }
      if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
          [IO.IOException]::new('QEMU artifact budget refuses reparse points in evidence; it never follows or removes them.'),
          'Elysium.QemuBudget.ReparsePoint', [Management.Automation.ErrorCategory]::InvalidData, $entry.FullName))
      }
      if ($entry.PSIsContainer) { $pending.Push($entry.FullName); continue }
      $bytes = [Elysium.QemuArtifactAllocationV1]::Bytes($entry.FullName)
      if ($allocatedBytes -gt [long]::MaxValue - $bytes -or $logicalBytes -gt [long]::MaxValue - $entry.Length) {
        throw 'QEMU artifact allocation count overflow.'
      }
      $allocatedBytes += $bytes
      $logicalBytes += $entry.Length
      $files++
      if ($allocatedBytes -gt $MaximumEvidenceBytes) {
        $PSCmdlet.ThrowTerminatingError([Management.Automation.ErrorRecord]::new(
          [IO.IOException]::new("QEMU evidence allocation exceeds $MaximumEvidenceBytes bytes; retire completed, unreferenced test disks before starting another run. No evidence was deleted."),
          'Elysium.QemuBudget.EvidenceLimit', [Management.Automation.ErrorCategory]::LimitsExceeded, $artifactRoot))
      }
    }
  }
  [pscustomobject]@{
    Scope = 'windowsQemuArtifactPreflightOnly'
    AllocatedBytes = $allocatedBytes
    LogicalBytes = $logicalBytes
    Files = $files
    MaximumEvidenceBytes = $MaximumEvidenceBytes
    FreeBytes = $freeBytes
    MinimumFreeBytes = $MinimumFreeBytes
    EvidenceRoot = $artifactRoot
    SnapshotOnly = $true
    EvidenceDeleted = $false
  }
}
