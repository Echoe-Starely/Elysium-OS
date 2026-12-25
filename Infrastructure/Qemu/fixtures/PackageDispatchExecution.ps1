function Invoke-PackageDispatchExecutionGate {
  param([Parameter(Mandatory)][ValidateSet('execute','reopen','interrupt','parent-exit','ack-loss','ack-early','ack-discard')][string]$Phase,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$PlanId)
  $device=Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-dispatch ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
  if($device -notmatch '^vd[a-z]+$'){throw 'Dispatched execution disk missing'}
  $interrupting=$Phase -in @('interrupt','parent-exit','ack-loss','ack-early','ack-discard')
  $observation=if($Phase -eq 'ack-discard'){'ack-discard-observed'}elseif($Phase -eq 'ack-early'){'ack-early-observed'}elseif($Phase -eq 'ack-loss'){'ack-loss-observed'}elseif($Phase -eq 'parent-exit'){'parent-observed'}else{'interruption-observed'}
  if($Phase -eq 'execute' -or $interrupting){
    $null=Invoke-Guest 'mkdir -m 700 /root/package-dispatch-execution-tests'
  }
  # Keep QA binaries on the guest temporary filesystem. Upload again after
  # reboot; never consume the native restore budget just to run a test driver.
  $probe=Join-Path $ProjectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-dispatch-execution-probe'
  Send-GuestFile $probe '/tmp/package-dispatch-execution-probe-bin'
  $hash=(Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
  if((Invoke-Guest 'sha256sum /tmp/package-dispatch-execution-probe-bin | cut -d" " -f1') -ne $hash){throw 'Dispatch execution probe differs'}
  $null=Invoke-Guest 'chmod 700 /tmp/package-dispatch-execution-probe-bin'
  if($interrupting){
    # These synchronous drivers have completed their final post-reboot calls.
    # Retain their exact bytes on tmpfs instead of consuming native restore
    # capacity during this independent case. No product or evidence is removed.
    $null=Invoke-Guest 'mkdir -m 700 /tmp/dispatch-retired-qa'
    $retired=@()
    foreach($name in @('package-artifact-probe','package-installed-probe')){
      $hostDriver=Join-Path $ProjectRoot "target/x86_64-unknown-linux-musl/release/examples/$name"
      $expected=(Get-FileHash $hostDriver -Algorithm SHA256).Hash.ToLowerInvariant()
      $old="/root/$name-bin";$new="/tmp/dispatch-retired-qa/$name-bin"
      if((Invoke-Guest "sha256sum $old | cut -d`" `" -f1") -ne $expected){throw 'Retired QA source differs'}
      $null=Invoke-Guest "test ! -e $new && test ! -L $new && mv $old $new && test ! -e $old && test ! -L $old"
      if((Invoke-Guest "sha256sum $new | cut -d`" `" -f1") -ne $expected){throw 'Retired QA destination differs'}
      $retired+=@{source=$old;destination=$new;sha256=$expected;sourceAbsent=$true}
    }
    [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-retired-drivers.json",(@{status='PASS';drivers=$retired}|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
    # This new-kernel case needs the trusted product source as well as the QA
    # driver. Both temporary files were removed by the preceding real reboot.
    $transport=Invoke-Guest 'if [ ! -e /tmp/package-review ]; then mkdir -m 700 /tmp/package-review || exit 1; fi; test ! -L /tmp/package-review && test -d /tmp/package-review && ls -ldn /tmp/package-review'
    $metadata=$transport -split '\s+'
    if($metadata.Count -lt 4 -or $metadata[0] -ne 'drwx------' -or $metadata[2] -ne '0' -or $metadata[3] -ne '0'){throw 'New-kernel transport is not private and root-owned'}
    $product=Join-Path $ProjectRoot '.tmp/openwrt-artifacts/x86_64/elysiumd'
    Send-GuestFile $product '/tmp/package-review/elysiumd'
    $productHash=(Get-FileHash -LiteralPath $product -Algorithm SHA256).Hash.ToLowerInvariant()
    if((Invoke-Guest 'sha256sum /tmp/package-review/elysiumd | cut -d" " -f1') -ne $productHash){throw 'New-kernel product retransmission differs'}
    $null=Invoke-Guest 'chmod 700 /tmp/package-review/elysiumd'
    # Reuse the same frozen catalog identities as the initial preflight setup.
    # /var/lib can be temporary in this guest. Existing mismatches fail closed;
    # only missing test inputs are retransmitted after the actual reboot.
    $manifest=Get-Content (Join-Path $ProjectRoot 'platform/openwrt/profiles/multi-uplink-artifacts.json') -Raw|ConvertFrom-Json
    $rows=@()
    foreach($repo in $manifest.repositories){
      if($repo.id -notmatch '^[a-z]+$'){throw 'Invalid frozen cold-input repository id'}
      $index=Join-Path $ProjectRoot ".tmp/openwrt-dependencies/multi-uplink/indexes/$($repo.index.localFilename)"
      if((Get-FileHash $index -Algorithm SHA256).Hash.ToLowerInvariant() -ne $repo.index.sha256){throw 'Cold-input source index differs'}
      $remote="/var/lib/elysium/package-catalog/$($repo.id)/packages.adb"
      $observed=Invoke-Guest "if [ -f $remote ]; then sha256sum $remote | cut -d`" `" -f1; else printf missing; fi"
      $retransmitted=$observed -eq 'missing'
      if($retransmitted){
        $null=Invoke-Guest "mkdir -p /var/lib/elysium/package-catalog/$($repo.id)"
        Send-GuestFile $index $remote
        $observed=Invoke-Guest "sha256sum $remote | cut -d`" `" -f1"
      }
      if($observed -ne $repo.index.sha256){throw 'Cold-input deployed index differs'}
      $rows+=@{repository=$repo.id;sha256=$observed;retransmitted=$retransmitted}
    }
    $null=Invoke-Guest 'test -f /root/package-authorization/admin.json && test -f /root/package-artifact-cache/libxtables12-1.8.10-r3.apk'
    [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-cold-inputs.json",(@{status='PASS';productSha256=$productHash;catalogs=$rows;privateCredentialPresent=$true;packageCachePresent=$true}|ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false))
  }
  $null=Invoke-Guest "mount -t ext4 -o nosuid,nodev,noexec /dev/$device /root/package-dispatch-execution-tests; chmod 700 /root/package-dispatch-execution-tests"
  try{
    $text=Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-dispatch-execution-probe-bin $Phase $PlanId"
  } catch {
    $probeError=$_
    if($interrupting){
      try{Receive-GuestFile "/root/package-dispatch-execution-tests/$observation.json" "$EvidenceDirectory/dispatch-$observation.json"}
      catch{[IO.File]::WriteAllText("$EvidenceDirectory/dispatch-interruption-observation-unavailable.txt",($_|Out-String),[Text.UTF8Encoding]::new($false))}
      if($Phase -eq 'parent-exit'){
        try{Receive-GuestFile '/root/package-dispatch-execution-tests/parent-owner-stderr.log' "$EvidenceDirectory/dispatch-parent-owner-stderr.log"}
        catch{[IO.File]::WriteAllText("$EvidenceDirectory/dispatch-parent-stderr-unavailable.txt",($_|Out-String),[Text.UTF8Encoding]::new($false))}
      }
      if($Phase -eq 'ack-loss'){
        try{Receive-GuestFile '/root/package-dispatch-execution-tests/ack-loss-receiver-stat.json' "$EvidenceDirectory/dispatch-ack-loss-receiver-stat.json"}
        catch{[IO.File]::WriteAllText("$EvidenceDirectory/dispatch-ack-stat-unavailable.txt",($_|Out-String),[Text.UTF8Encoding]::new($false))}
      }
      if($Phase -eq 'ack-early'){
        try{Receive-GuestFile '/root/package-dispatch-execution-tests/ack-early-before-complete.json' "$EvidenceDirectory/dispatch-ack-early-before-complete.json"}
        catch{[IO.File]::WriteAllText("$EvidenceDirectory/dispatch-ack-early-unavailable.txt",($_|Out-String),[Text.UTF8Encoding]::new($false))}
      }
      if($Phase -eq 'ack-discard'){
        foreach($name in @('ack-discarded','ack-discard-receiver-stat')){
          try{Receive-GuestFile "/root/package-dispatch-execution-tests/$name.json" "$EvidenceDirectory/dispatch-$name.json"}
          catch{[IO.File]::WriteAllText("$EvidenceDirectory/dispatch-$name-unavailable.txt",($_|Out-String),[Text.UTF8Encoding]::new($false))}
        }
      }
    }
    throw $probeError
  }
  [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-execution-$Phase.json",$text,[Text.UTF8Encoding]::new($false))
  $proof=$text|ConvertFrom-Json
  $expectedScope=if($Phase -eq 'ack-discard'){'authenticatedDiscardedAckOnly'}elseif($Phase -eq 'ack-early'){'authenticatedImmediateAckLossOnly'}elseif($Phase -eq 'ack-loss'){'authenticatedAckChannelLossOnly'}elseif($Phase -eq 'parent-exit'){'authenticatedParentExitOnly'}elseif($Phase -eq 'interrupt'){'authenticatedReceiverInterruptionOnly'}else{'authenticatedIsolatedCandidateOnly'}
  if($proof.status -ne 'PASS' -or $proof.scope -ne $expectedScope -or $proof.planId -ne $PlanId -or $proof.nativeUnmodified -ne $true -or $proof.canExecute -ne $false -or $proof.transactionFinalized -ne $false){throw 'Dispatched execution proof invalid'}
  if($Phase -eq 'execute'){
    if($proof.actualSignedInstall -ne $true -or $proof.sameOriginalSession -ne $true -or $proof.changedCacheRefusedBeforeAllocation -ne $true -or $proof.liveInstall -ne $false){throw 'Authenticated isolated installation missing'}
    $output=Invoke-Guest '/tmp/package-backup-tests package_dispatch_execution --test-threads=1'
    [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-execution-unit.txt",$output,[Text.UTF8Encoding]::new($false))
    if($output -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;'){throw 'Dispatch execution unit coverage incomplete'}
  } elseif($interrupting){
    Receive-GuestFile "/root/package-dispatch-execution-tests/$observation.json" "$EvidenceDirectory/dispatch-$observation.json"
    if($Phase -eq 'parent-exit'){
      Receive-GuestFile '/root/package-dispatch-execution-tests/parent-owner-stderr.log' "$EvidenceDirectory/dispatch-parent-owner-stderr.log"
      if($proof.ownerExitCode -ne 73 -or $proof.ownerReaped -ne $true -or $proof.ownerSkippedPendingDrop -ne $true -or $proof.receiverReaped -ne $true -or $proof.receiverPidfdObserved -ne $true -or $proof.explicitReceiverSignalSent -ne $false){throw 'Real initiating parent exit missing'}
    }
    if($Phase -eq 'ack-discard'){
      foreach($name in @('ack-discarded','ack-discard-receiver-stat')){
        Receive-GuestFile "/root/package-dispatch-execution-tests/$name.json" "$EvidenceDirectory/dispatch-$name.json"
      }
      if($proof.receiverExitCode -ne 0 -or $null -ne $proof.receiverSignal -or $proof.receiverStoppedBeforeComplete -ne $true -or $proof.waitedForReceiverBeforeComplete -ne $true -or $proof.qaAckConsumed -ne $true -or $proof.qaAckForwarded -ne $false -or $proof.pendingReceiptValidated -ne $false -or $proof.ackReadAttempted -ne $true -or $proof.ackReceived -ne $false -or !$proof.unconfirmed -or $proof.channel.shutdownSucceeded -ne $false -or $proof.discardedPacket.status -ne 'DISCARDED'){throw 'Actual successful ACK consumed/discarded window missing'}
    } elseif($Phase -eq 'ack-early'){
      Receive-GuestFile '/root/package-dispatch-execution-tests/ack-early-before-complete.json' "$EvidenceDirectory/dispatch-ack-early-before-complete.json"
      if($null -ne $proof.receiverExitCode -or $null -ne $proof.receiverSignal -or $null -ne $proof.receiverStoppedBeforeComplete -or $proof.waitedForReceiverBeforeComplete -ne $false -or $proof.liveReceiverObservedBeforeComplete -ne $true -or $proof.unconfirmedWaitMillis -lt 0 -or $proof.ackReadAttempted -ne $true -or $proof.ackReceived -ne $false -or !$proof.unconfirmed -or $proof.channel.shutdownSucceeded -ne $true){throw 'Immediate actual channel failure/Unconfirmed missing'}
    } elseif($Phase -eq 'ack-loss'){
      Receive-GuestFile '/root/package-dispatch-execution-tests/ack-loss-receiver-stat.json' "$EvidenceDirectory/dispatch-ack-loss-receiver-stat.json"
      if($proof.receiverExitCode -ne 2 -or $null -ne $proof.receiverSignal -or $proof.receiverStoppedBeforeComplete -ne $true -or $proof.ackReadAttempted -ne $true -or $proof.ackReceived -ne $false -or !$proof.unconfirmed -or $proof.channel.shutdownSucceeded -ne $true){throw 'Actual receipt channel loss/Unconfirmed missing'}
    } elseif($proof.receiverSignal -ne 9){throw 'Actual receiver SIGKILL missing'}
    if($proof.payloadProcessesObserved -lt 1 -or $proof.receiverReaped -ne $true -or $proof.ackRead -ne $false -or $proof.originalKernelQuiescent -ne $true -or $proof.sameKernelRecovery -ne $true -or $proof.loopsDetachedBeforeRecovery -ne $true -or $proof.loopReleaseWaitMillis -gt 20000 -or $proof.liveRestore -ne $false){throw 'Original admitted workload recovery missing'}
  } elseif($proof.newKernel -ne $true -or $proof.recordState -ne 'recoveryRequired' -or $proof.liveRestore -ne $false){throw 'Dispatched execution original recovery missing'}
  foreach($revision in @('001','002','003')){
    Receive-GuestFile "/root/package-dispatch-execution-tests/accepted/journal/$PlanId/$revision.json" "$EvidenceDirectory/dispatch-execution-record-$revision-$Phase.json"
  }
  if($Phase -eq 'reopen' -or $interrupting){
    Receive-GuestFile "/root/package-dispatch-execution-tests/accepted/journal/$PlanId/004.json" "$EvidenceDirectory/dispatch-execution-record-004.json"
  }
  $null=Invoke-Guest 'sync; umount /root/package-dispatch-execution-tests'
  return $proof
}
