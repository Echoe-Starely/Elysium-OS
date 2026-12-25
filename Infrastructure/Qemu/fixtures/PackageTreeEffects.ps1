function Assert-PackageTreeEffects($Worker, [string]$Action) {
  $effects = $Worker.result.execution.treeEffects
  if ($null -eq $effects -or $effects.scope -ne 'quiescentCandidateFullTreeEffectsOnly' -or $effects.planSha256 -ne $Worker.planSha256 -or $effects.beforeManifestSha256 -ne $Worker.candidateBaseline.manifestSha256 -or $effects.entriesBefore -ne $Worker.candidateBaseline.entries -or $effects.activationVerified -ne $false -or $effects.canExecute -ne $false) { throw 'Original full-tree effects binding missing.' }
  foreach ($field in @('beforeManifestSha256','afterManifestSha256','changesSha256')) {
    if ($effects.$field -notmatch '^[a-f0-9]{64}$') { throw "Invalid effects digest: $field" }
  }
  foreach ($field in @('entriesBefore','entriesAfter','created','removed','modified','unchanged')) {
    $value = $effects.$field
    if (($value -isnot [long] -and $value -isnot [int]) -or $value -lt 0 -or $value -gt 16384) { throw "Invalid effects count: $field" }
  }
  if ($effects.entriesBefore -ne ($effects.removed + $effects.modified + $effects.unchanged) -or $effects.entriesAfter -ne ($effects.created + $effects.modified + $effects.unchanged) -or $effects.beforeManifestSha256 -eq $effects.afterManifestSha256) { throw 'Effects do not account for both original complete trees.' }
  if (($Action -eq 'install' -and $effects.created -lt 1) -or ($Action -eq 'remove' -and $effects.removed -lt 1) -or ($Action -eq 'upgrade' -and $effects.modified -lt 1) -or $Action -notin @('install','remove','upgrade')) { throw 'Actual native lifecycle effects missing.' }
}
