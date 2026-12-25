# Dedicated coordination/cancellation fixture; never changes a physical device.
function Test-ImageUpdateCoordination {
    $facts.updateCoordination=[ordered]@{status='RUNNING';phase='writer-exclusion'}
    $coord=$facts.updateCoordination
    function Mutation-Api([string]$Path,[string]$Method='GET',[object]$Body=$null){
        $params=@{Uri="http://127.0.0.1:$httpPort$Path";Method=$Method;TimeoutSec=15;SkipHttpErrorCheck=$true;WebSession=$session;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
        if($Method -ne 'GET'){$params.ContentType='application/json';$params.Body=$Body|ConvertTo-Json -Depth 8 -Compress;$params.Headers['X-Elysium-CSRF']=$script:updateStatusCsrf}
        $r=Invoke-WebRequest @params
        @{status=[int]$r.StatusCode;body=($r.Content|ConvertFrom-Json)}
    }
    $ports=Mutation-Api '/api/v1/network/ports'
    $wan=@($ports.body.ports|Where-Object currentRole -eq 'WAN')
    if($ports.status -ne 200 -or $wan.Count -ne 1){throw 'Coordination fixture requires its actual single WAN.'}
    $profile=@{profile=@{stableHardwareId=$wan[0].hardwareId;connection=@{type='staticIpv4';address='10.70.1.200';netmask='255.255.255.0';gateway='10.70.1.2';dnsServers=@('10.70.1.2')}}}
    $coord.recoveryBefore=Mutation-Api '/api/v1/ecosystem/recovery'
    if($coord.recoveryBefore.status -ne 200 -or $coord.recoveryBefore.body.canExecute){throw 'Read-only package recovery observation failed.'}
    $coord.packageWritesDisabled=Guest 'set -eu; test "$(uci -q get elysiumd.main.package_rpcd_upgrade_enabled)" = 0; echo PACKAGE_HTTP_WRITES_DISABLED'
    function Assert-WritersBlocked {
        $credentials=Mutation-Api '/api/v1/auth/credentials' 'POST' @{currentPassword='abc123';username='Elysium'}
        $network=Mutation-Api '/api/v1/network/change/connection' 'POST' $profile
        if($credentials.status -ne 409 -or $credentials.body.error -cne 'system_change_busy'){throw 'Credential write was not excluded by the update.'}
        if($network.status -notin @(409,503) -or $network.body.error -notin @('network_change_rejected','network_control_unavailable')){throw 'Network write was not excluded by the update.'}
        $read=Update-Api
        if($read.StatusCode -ne 200){throw 'Update exclusion interrupted authenticated reads.'}
        @{credentials=$credentials;network=$network;observation=($read.Content|ConvertFrom-Json)}
    }
    function Refused-Prepare {
        $text=Guest @'
set +e
/usr/sbin/elysiumd --system-update-prepare /tmp/update-status.elyupd 2>&1
result=$?
printf '\nPREPARE_EXIT=%s\n' "$result"
test "$result" = 2
'@
        if($text -notmatch 'PREPARE_EXIT=2'){throw 'A conflicting update preparation was accepted.'}
        $text
    }
    # This small, separately compiled probe only holds existing fixed lock files.
    $probe=(Resolve-Path -LiteralPath $UpdateCoordinationProbe).ProviderPath
    $coord.probeSha256=Digest $probe
    $start=[Diagnostics.ProcessStartInfo]::new('ssh');$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardInput=$true
    foreach($arg in $sshArgs){$start.ArgumentList.Add([string]$arg)}
    $start.ArgumentList.Add('cat >/tmp/elysium-mutation-probe; chmod 0700 /tmp/elysium-mutation-probe')
    $send=[Diagnostics.Process]::Start($start);$stream=[IO.File]::OpenRead($probe)
    try{$stream.CopyTo($send.StandardInput.BaseStream);$send.StandardInput.Close();if(!$send.WaitForExit(15000) -or $send.ExitCode){throw 'Coordination probe transfer failed.'}}finally{$stream.Dispose();$send.Dispose()}
    if((Guest 'sha256sum /tmp/elysium-mutation-probe') -notmatch "^$($coord.probeSha256) "){throw 'Coordination probe bytes differ.'}
    $coord.inactiveBeforeDenials=Guest 'sha256sum /dev/vda3'
    $coord.conflictingLocks=@()
    foreach($mode in @('shared','apk','exclusive')){
        $null=Guest "set -eu; /tmp/elysium-mutation-probe $mode >/tmp/mutation-probe.log 2>&1 </dev/null & echo `$! >/tmp/mutation-probe.pid"
        try{
            $null=Guest 'set -eu; for attempt in $(seq 1 20); do if grep -q READY /tmp/mutation-probe.log; then exit 0; fi; sleep 1; done; cat /tmp/mutation-probe.log; exit 1'
            $row=[ordered]@{mode=$mode;prepareRefusal=(Refused-Prepare)}
            if($row.prepareRefusal -notmatch 'temporarily unavailable|os error 11'){throw 'Preparation failed for an unrelated reason instead of its held lock.'}
            if($mode -ceq 'exclusive'){$row.writerRefusals=Assert-WritersBlocked}
            $coord.conflictingLocks+=,$row
        }finally{$null=Guest 'kill -TERM "$(cat /tmp/mutation-probe.pid)"; sleep 1'}
    }
    $coord.inactiveAfterDenials=Guest 'set -eu; test ! -e /etc/elysium/update/prepared.json; sha256sum /dev/vda3'
    if($coord.inactiveBeforeDenials -cne $coord.inactiveAfterDenials){throw 'A denied preparation modified its candidate slot.'}
    $coord.phase='actual-preparation-exclusion'
    $prepareStart=[Diagnostics.ProcessStartInfo]::new('ssh');$prepareStart.UseShellExecute=$false;$prepareStart.CreateNoWindow=$true;$prepareStart.RedirectStandardError=$true
    foreach($arg in $sshArgs){$prepareStart.ArgumentList.Add([string]$arg)}
    $prepareStart.ArgumentList.Add('-n')
    $prepareStart.ArgumentList.Add('echo $$ >/tmp/coordination-prepare.pid; exec /usr/sbin/elysiumd --system-update-prepare /tmp/update-status.elyupd >/tmp/coordination-prepare.log 2>&1')
    $preparing=[Diagnostics.Process]::Start($prepareStart)
    try{
        $offset=[long]$signed.bundle.bytes-536870912
        $observer='set -eu; for attempt in $(seq 1 4); do if [ -s /tmp/coordination-prepare.pid ]; then break; fi; sleep 1; done; pid=$(cat /tmp/coordination-prepare.pid); /tmp/elysium-mutation-probe observe "$pid" OFFSET LENGTH; cat /etc/elysium/update/prepared.json'
        $coord.pausedPreparation=Guest ($observer.Replace('OFFSET',[string]$offset).Replace('LENGTH',[string]$signed.bundle.bytes))
        $coord.actualPreparationWriterRefusals=Assert-WritersBlocked
        if($coord.actualPreparationWriterRefusals.observation.phase -cne 'preparing' -or !$coord.actualPreparationWriterRefusals.observation.busy){throw 'Paused real preparation is not observed as busy.'}
    }catch{
        $coord.preparationDiagnostic=Guest 'cat /tmp/coordination-prepare.log; true'
        throw
    }finally{$null=Guest 'if [ -e /tmp/coordination-prepare.pid ]; then kill -CONT "$(cat /tmp/coordination-prepare.pid)" 2>/dev/null || true; fi'}
    try{if(!$preparing.WaitForExit(120000)){$preparing.Kill();throw 'Coordinated preparation timed out.'};if($preparing.ExitCode){throw (Guest 'cat /tmp/coordination-prepare.log')}}finally{$preparing.Dispose()}
    $coord.prepared=Guest 'cat /tmp/coordination-prepare.log'|ConvertFrom-Json
    $coord.armed=Guest '/usr/sbin/elysiumd --system-update-arm'|ConvertFrom-Json
    $coord.armedWriterRefusals=Assert-WritersBlocked
    if($coord.armedWriterRefusals.observation.phase -cne 'awaitingBoot' -or $coord.armedWriterRefusals.observation.busy){throw 'Durable armed barrier does not survive releasing the writer process.'}
    $coord.cancelled=Guest '/usr/sbin/elysiumd --system-update-cancel'|ConvertFrom-Json
    $coord.cancelAgain=Guest '/usr/sbin/elysiumd --system-update-cancel'|ConvertFrom-Json
    if($coord.cancelled.status -cne 'CANCELLED' -or !$coord.cancelled.bootSelectionChanged -or $coord.cancelAgain.status -cne 'NOT_PENDING'){throw 'Pre-reboot update cancellation did not clear its trial.'}
    $coord.statusAfterCancellation=(Update-Api).Content|ConvertFrom-Json
    if($coord.statusAfterCancellation.phase -cne 'idle' -or $coord.statusAfterCancellation.current.slot -cne 'A'){throw 'Cancelled update still appears scheduled.'}
    $coord.phase='writes-after-cancellation'
    $credentialWrite=Mutation-Api '/api/v1/auth/credentials' 'POST' @{currentPassword='abc123';username='Elysium'}
    if($credentialWrite.status -ne 200){throw 'Credential writes did not resume after cancellation.'}
    Login-UpdateStatus
    $coord.credentialWriteAfterCancellation=$credentialWrite.status
    $changed=Mutation-Api '/api/v1/network/change/connection' 'POST' $profile
    if($changed.status -ne 200){throw ('Network writes did not resume: '+($changed.body|ConvertTo-Json -Compress))}
    try{
        $coord.pendingNetworkRefusal=Refused-Prepare
        if($coord.pendingNetworkRefusal -notmatch 'pending network transaction'){throw 'Preparation did not identify the actual pending network change.'}
        $coord.networkTransaction=$changed.body.change.transactionId
    }finally{
        $undone=Mutation-Api "/api/v1/network/change/$($changed.body.change.transactionId)/undo" 'POST' @{}
        if($undone.status -ne 200){throw 'Fixture network undo failed after cancellation.'}
    }
    $coord.gatewayAfterCancellation=Test-ImageGateway 'after-cancelling-system-update'
    & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
    ManagementLink $false;$coord.wiredAfterCancelledReboot=WiredHealth $true;ManagementLink $true
    $coord.bootAfterCancelledReboot=Boot $facts.bootAfter
    Login-UpdateStatus
    $coord.statusAfterCancelledReboot=(Update-Api).Content|ConvertFrom-Json
    if($coord.statusAfterCancelledReboot.current.slot -cne 'A' -or $coord.statusAfterCancelledReboot.phase -cne 'idle'){throw 'Cancelled update still entered its candidate after reboot.'}
    $coord.gatewayAfterCancelledReboot=Test-ImageGateway 'after-cancelled-update-reboot'
    $coord.recoveryAfter=Mutation-Api '/api/v1/ecosystem/recovery'
    if($coord.recoveryAfter.status -ne 200 -or $coord.recoveryAfter.body.canExecute){throw 'Package recovery observation did not return after cancellation.'}
    Send-StatusBundle
    $coord.status='PASS';$coord.phase='complete'
}
