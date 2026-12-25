function Invoke-PackageDispatchPreparationGate {
  param([Parameter(Mandatory)][ValidateSet('prepare','reopen')][string]$Phase,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$PlanId)
  if($Phase -eq 'prepare'){
    $probe=Join-Path $ProjectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-dispatch-preparation-probe'
    Send-GuestFile $probe '/root/package-dispatch-preparation-probe-bin'
    $hash=(Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
    if((Invoke-Guest 'sha256sum /root/package-dispatch-preparation-probe-bin | cut -d" " -f1') -ne $hash){throw 'Dispatch preparation probe differs'}
    $null=Invoke-Guest 'chmod 700 /root/package-dispatch-preparation-probe-bin'
  }
  $text=Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-dispatch-preparation-probe-bin $Phase $PlanId"
  [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-preparation-$Phase.json",$text,[Text.UTF8Encoding]::new($false))
  $proof=$text|ConvertFrom-Json
  if($proof.status -ne 'PASS' -or $proof.scope -ne 'authenticatedOriginalPreparationOnly' -or $proof.planId -ne $PlanId -or $proof.packageMutation -ne $false -or $proof.canExecute -ne $false){throw 'Dispatch preparation proof invalid'}
  if($Phase -eq 'prepare'){
    if($proof.preparedHistories -lt 2 -or ($proof.preparedHistories+$proof.uncertainHistories) -ne 3 -or $proof.lostAckPreparedRetained -ne $true -or $proof.parentExitHistoryRetained -ne $true){throw 'Original interrupted preparation evidence missing'}
  } elseif($proof.newKernel -ne $true -or $proof.explicitlyCancelled -lt 2 -or ($proof.explicitlyCancelled+$proof.uncertainRetained) -ne 3 -or $proof.replayRejected -ne $true){throw 'Original preparation restart reconciliation missing'}
  foreach($name in @('accepted','lost-ack','parent-exit')){
    Receive-GuestFile "/root/package-reviewed-execution-tests/dispatch/$name/journal/$PlanId/001.json" "$EvidenceDirectory/dispatch-$name-prepared-$Phase.json"
    if($proof.histories.$name.kind -eq 'uncertain'){
      Receive-GuestFile "/root/package-reviewed-execution-tests/dispatch/$name/journal/$PlanId/.pending" "$EvidenceDirectory/dispatch-$name-pending-$Phase.json"
    } elseif($Phase -eq 'reopen'){
      Receive-GuestFile "/root/package-reviewed-execution-tests/dispatch/$name/journal/$PlanId/002.json" "$EvidenceDirectory/dispatch-$name-cancelled.json"
    }
  }
  return $proof
}
