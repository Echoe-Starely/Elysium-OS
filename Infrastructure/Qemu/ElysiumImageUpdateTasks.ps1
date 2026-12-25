function Test-ImageUpdateTasks([string]$PreviousBoot){
    $facts.updateTasks=[ordered]@{status='RUNNING';phase='admission';operations=@()}
    $taskProof=$facts.updateTasks
    $targetDigest=$signed.manifestSha256
    function Task-Request([string]$Method,[string]$Path,[object]$Body=$null,[switch]$Anonymous,[switch]$NoCsrf){
        $parameters=@{Uri="http://127.0.0.1:$httpPort$Path";Method=$Method;TimeoutSec=10;SkipHttpErrorCheck=$true;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
        if(!$Anonymous){$parameters.WebSession=$session}
        if($Method -eq 'POST'){
            $parameters.ContentType='application/json'
            $parameters.Body=$Body|ConvertTo-Json -Compress
            if(!$NoCsrf){$parameters.Headers['X-Elysium-CSRF']=$script:updateStatusCsrf}
        }
        $response=Invoke-WebRequest @parameters
        @{status=[int]$response.StatusCode;body=($response.Content|ConvertFrom-Json)}
    }
    function Start-UpdateAction([string]$Action,[string]$Digest=$targetDigest){
        $response=Task-Request 'POST' '/api/v1/system/update/task' @{action=$Action;manifestSha256=$Digest}
        if($response.status -ne 202 -or $response.body.task.state -cne 'accepted' -or $response.body.task.action -cne $Action -or $response.body.task.manifestSha256 -cne $Digest){throw ('Task admission failed: '+($response|ConvertTo-Json -Compress))}
        $response.body.task
    }
    function Wait-UpdateAction($Admission,[string]$Expected='succeeded'){
        $until=(Get-Date).AddSeconds(100)
        do{
            $status=Task-Request 'GET' '/api/v1/system/update/task'
            if($status.status -ne 200 -or $status.body.task.id -cne $Admission.id){throw 'Update task identity changed during execution.'}
            $task=$status.body.task
            if($task.state -in @('succeeded','failed')){
                if($task.state -cne $Expected){throw ('Unexpected task outcome: '+($task|ConvertTo-Json -Compress))}
                return $task
            }
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $until)
        throw 'Update task did not finish.'
    }
    $taskProof.uploadBefore=Task-Request 'GET' '/api/v1/system/update/upload'
    if($taskProof.uploadBefore.status -ne 200 -or $taskProof.uploadBefore.body.upload.manifestSha256 -cne $targetDigest -or !$taskProof.uploadBefore.body.upload.canPrepare){throw 'Staged upload was not rediscovered after restart.'}
    $body=@{action='prepare';manifestSha256=$targetDigest}
    $taskProof.anonymous=(Task-Request 'POST' '/api/v1/system/update/task' $body -Anonymous).status
    $taskProof.missingCsrf=(Task-Request 'POST' '/api/v1/system/update/task' $body -NoCsrf).status
    $taskProof.unexpectedField=(Task-Request 'POST' '/api/v1/system/update/task' @{action='prepare';manifestSha256=$targetDigest;path='/tmp/invalid'}).status
    if($taskProof.anonymous -ne 401 -or $taskProof.missingCsrf -ne 403 -or $taskProof.unexpectedField -ne 400){throw 'Task admission did not enforce session and typed input.'}
    if($ValidateNativeDdns){Initialize-NativeDdnsFixture}
    if($ValidateExtendedNetworkConfiguration){
        $expectedConfigurationPayload=Get-Content -LiteralPath $ExtendedConfigurationPayloadReceipt -Raw|ConvertFrom-Json
        if($expectedConfigurationPayload.status -cne 'PASS' -or !$expectedConfigurationPayload.signatureVerifiedIndependentlyWithOpenSSL -or $expectedConfigurationPayload.bundleSha256 -cne $signed.bundle.sha256){throw 'Extended configuration target payload was not independently verified.'}
        Copy-Item -LiteralPath $ExtendedConfigurationPayloadReceipt -Destination (Join-Path $inputDirectory 'extended-configuration-payload.json')
        $null=Guest @'
set -eu
uci set mwan3.globals.elysium_upgrade_fixture='original-multiwan-value'
uci set ddns.elysium_upgrade_fixture=service
uci set ddns.elysium_upgrade_fixture.enabled='0'
uci set ddns.elysium_upgrade_fixture.lookup_host='upgrade-fixture.invalid'
uci set ddns.elysium_upgrade_fixture.username='fixture-user'
uci set ddns.elysium_upgrade_fixture.password='fixture-network.wan.password-value'
uci commit mwan3
uci commit ddns
'@
        $taskProof.extendedConfiguration=[ordered]@{before=(Guest 'sha256sum /etc/config/mwan3 /etc/config/ddns')}
    }
    $taskProof.configurationBefore=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system'
    $taskProof.earlyRestart=Wait-UpdateAction (Start-UpdateAction 'restart') 'failed'
    $taskProof.wrongBundle=Wait-UpdateAction (Start-UpdateAction 'prepare' ('0'*64)) 'failed'
    $taskProof.afterWrongBundle=(Update-Api).Content|ConvertFrom-Json
    if($taskProof.afterWrongBundle.phase -cne 'idle'){throw 'A different manifest entered installation.'}
    $taskProof.phase='prepare'
    $prepare=Start-UpdateAction 'prepare'
    $taskProof.duplicate=(Task-Request 'POST' '/api/v1/system/update/task' $body).status
    if($taskProof.duplicate -ne 409){throw 'Concurrent update task was not excluded.'}
    $taskProof.operations+=,(Wait-UpdateAction $prepare)
    $taskProof.prepared=(Update-Api).Content|ConvertFrom-Json
    if($taskProof.prepared.phase -cne 'prepared'){throw 'Prepare task did not reach the durable prepared state.'}
    if($ValidateExtendedNetworkConfiguration){
        $sourceRecord=Guest 'cat /etc/elysium/update/prepared.json'|ConvertFrom-Json
        $taskProof.extendedConfiguration.sourceReceiptIncludesBoth=$sourceRecord.configurationSha256.PSObject.Properties.Name -contains 'etc/config/mwan3' -and $sourceRecord.configurationSha256.PSObject.Properties.Name -contains 'etc/config/ddns'
    }
    if($ValidateConfigurationInheritanceFallback){
        if($taskProof.extendedConfiguration.sourceReceiptIncludesBoth){throw 'Inheritance fallback requires an actual legacy source without the supplemental receipt.'}
        $taskProof.phase='invalid-legacy-configuration-fallback'
        $fallback=[ordered]@{status='RUNNING';bootBefore=(Guest 'cat /proc/sys/kernel/random/boot_id')}
        $taskProof.inheritanceFallback=$fallback
        $null=Guest @'
set -eu
test -f /etc/config/ddns
test ! -L /etc/config/ddns
test ! -e /etc/config/ddns.elysium-fixture-original
test ! -L /etc/config/ddns.elysium-fixture-original
mv /etc/config/ddns /etc/config/ddns.elysium-fixture-original
ln -s system /etc/config/ddns
sync
'@
        try{
            $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'schedule'))
            $fallback.restartAdmission=Start-UpdateAction 'restart'
            ManagementLink $false
            try{$fallback.wiredAfterRestart=WiredHealth $true}finally{ManagementLink $true}
            $fallback.bootAfter=Boot $fallback.bootBefore
            Login-UpdateStatus
            $fallback.sourceStatus=(Update-Api).Content|ConvertFrom-Json
            if(($fallback.sourceStatus.current|ConvertTo-Json -Compress) -cne ($facts.updateStatus.snapshot.current|ConvertTo-Json -Compress) -or $fallback.sourceStatus.current.slot -cne 'A'){throw 'Invalid inherited configuration did not return to the original system.'}
            $fallback.candidateRaw=Guest @'
set -eu
proof=/mnt/elysium-failed-inheritance-proof
test ! -e "$proof"
mkdir -m 700 "$proof"
trap 'umount "$proof" 2>/dev/null || true; rmdir "$proof" 2>/dev/null || true' EXIT
mount -t ext4 -o ro,noload /dev/vda3 "$proof"
failure="$proof/etc/elysium/update/configuration-inheritance-failure.json"
test -f "$failure"
printf '{"failure":'
cat "$failure"
printf ',"pending":'
cat "$proof/etc/elysium/update/pending.json"
printf ',"permissions":"%s"}\n' "$(ls -ln "$failure")"
'@
            $fallback.candidate=$fallback.candidateRaw|ConvertFrom-Json
            if($fallback.candidate.failure.code -cne 'configuration_inheritance_failed' -or $fallback.candidate.failure.osError -ne 40 -or $fallback.candidate.permissions -notmatch '^-rw-------\s+1\s+0\s+0\s' -or $fallback.candidate.pending.phase -cne 'prepared' -or $fallback.candidate.pending.manifestSha256 -cne $targetDigest){throw 'Failed candidate did not retain its private, matching pre-confirmation failure record.'}
        }finally{
            $null=Guest @'
set -eu
if [ -f /etc/config/ddns.elysium-fixture-original ] && [ -L /etc/config/ddns ]; then
    rm /etc/config/ddns
    mv /etc/config/ddns.elysium-fixture-original /etc/config/ddns
    sync
fi
'@
        }
        $fallback.configurationAfterRestore=Guest 'sha256sum /etc/config/mwan3 /etc/config/ddns'
        if($fallback.configurationAfterRestore -cne $taskProof.extendedConfiguration.before){throw 'Fallback did not preserve the original supplemental settings.'}
        $fallback.gateway=Test-ImageGateway 'after-inheritance-fallback'
        $fallback.status='PASS'
        $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'cancel'))
        $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'prepare'))
        $taskProof.prepared=(Update-Api).Content|ConvertFrom-Json
    }
    $taskProof.phase='schedule-and-cancel'
    $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'schedule'))
    $taskProof.scheduled=(Update-Api).Content|ConvertFrom-Json
    if($taskProof.scheduled.phase -cne 'awaitingBoot'){throw 'Schedule did not persist the trial.'}
    if($ValidateApplicationData){
        $taskProof.applicationDataWhileArmed=Guest '/usr/sbin/elysiumd --application-data-directory elysium.system'
        if($taskProof.applicationDataWhileArmed -cne $facts.applicationData.path){throw 'Scheduled upgrade blocked application data needed for startup.'}
    }
    if($ValidateContainerRuntime){
        $blocked=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/containers/engine" -Method PUT -ContentType application/json -Body '{"enabled":false}' -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:updateStatusCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        $taskProof.engineWriteWhileArmed=@{status=[int]$blocked.StatusCode;error=($blocked.Content|ConvertFrom-Json).error}
        if($taskProof.engineWriteWhileArmed.status -ne 409 -or $taskProof.engineWriteWhileArmed.error -cne 'system_mutation_busy'){throw 'Scheduled upgrade did not block a container policy change.'}
    }
    if($ValidateContainerControl){
        $fresh=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$fresh.Cookies=$session.Cookies
        $blocked=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/containers/$($facts.containers.containerId)/state" -Method POST -ContentType application/json -Body '{"running":false}' -WebSession $fresh -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:updateStatusCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        $taskProof.containerStateWhileArmed=@{status=[int]$blocked.StatusCode;error=($blocked.Content|ConvertFrom-Json).error}
        if($taskProof.containerStateWhileArmed.status -ne 409 -or $taskProof.containerStateWhileArmed.error -cne 'container_operation_busy'){throw 'Scheduled upgrade did not block container state mutation.'}
    }
    $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'cancel'))
    $taskProof.cancelled=(Update-Api).Content|ConvertFrom-Json
    if($taskProof.cancelled.phase -cne 'idle'){throw 'Cancel did not clear the scheduled trial.'}
    $taskProof.phase='restart'
    $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'prepare'))
    $taskProof.operations+=,(Wait-UpdateAction (Start-UpdateAction 'schedule'))
    try{
        # Reboot starts only after the 202 response has been written.
        $taskProof.restartAdmission=Start-UpdateAction 'restart'
        ManagementLink $false
        $taskProof.wiredAfterRestart=WiredHealth $true
    }finally{ManagementLink $true}
    $taskProof.bootAfter=Boot $PreviousBoot
    Login-UpdateStatus
    $until=(Get-Date).AddSeconds(65)
    do{
        $taskProof.confirmed=(Update-Api).Content|ConvertFrom-Json
        if($taskProof.confirmed.phase -ceq 'confirmed'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $until)
    if($taskProof.confirmed.phase -cne 'confirmed' -or $taskProof.confirmed.current.slot -cne 'B' -or $taskProof.confirmed.current.releaseCounter -cne [string]$signed.manifest.releaseCounter){throw 'HTTP restart did not enter and confirm the candidate.'}
    if($ValidateNativeDdns){Test-NativeDdnsRuntime 'after-candidate-confirmation' -Reconnect}
    if($ValidateDataGrowth){Test-ImageDataGrowth 'after-candidate-confirmation'}
    if($ValidateApplicationData){Test-ImageApplicationData 'after-candidate-confirmation'}
    if($ValidateContainerRuntime){Test-ImageContainerRuntime 'after-candidate-confirmation'}
    $taskProof.uploadAfter=Task-Request 'GET' '/api/v1/system/update/upload'
    if($taskProof.uploadAfter.status -ne 200 -or $taskProof.uploadAfter.body.upload.manifestSha256 -cne $targetDigest -or $taskProof.uploadAfter.body.upload.canPrepare){throw 'Installed candidate should not be eligible for repeat preparation.'}
    $taskProof.configurationAfter=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system'
    if($taskProof.configurationBefore -cne $taskProof.configurationAfter){throw 'HTTP update changed persisted core configuration.'}
    if($ValidateExtendedNetworkConfiguration){
        $extended=$taskProof.extendedConfiguration
        $extended.installedPrograms=Guest 'sha256sum /usr/sbin/elysiumd /usr/sbin/elysium-networkd'
        foreach($file in $expectedConfigurationPayload.files.PSObject.Properties){if($extended.installedPrograms -notmatch [regex]::Escape($file.Value.sha256+'  /'+$file.Name)){throw 'Candidate configuration acceptance used a different program payload.'}}
        $extended.after=Guest 'sha256sum /etc/config/mwan3 /etc/config/ddns'
        if($ValidateConfigurationInheritanceFallback){$taskProof.failureRecordAbsentAfterSuccessfulRetry=Guest 'test ! -e /etc/elysium/update/configuration-inheritance-failure.json && echo NO_STALE_FAILURE'}
        if($extended.before -cne $extended.after){throw 'Signed update lost persisted multi-WAN or DDNS configuration.'}
        $pendingRecord=Guest 'cat /etc/elysium/update/pending.json'|ConvertFrom-Json
        if($pendingRecord.configurationSha256.PSObject.Properties.Name -notcontains 'etc/config/mwan3' -or $pendingRecord.configurationSha256.PSObject.Properties.Name -notcontains 'etc/config/ddns'){throw 'Candidate confirmation did not cover the supplemental settings.'}
        if(!$extended.sourceReceiptIncludesBoth){
            $extended.inheritance=Guest 'cat /etc/elysium/update/configuration-inheritance.json'|ConvertFrom-Json
            if(!$extended.inheritance.sourceMountedReadOnly -or !$extended.inheritance.sourceFilesystemClean -or $extended.inheritance.sourceSlot -cne 'A' -or $extended.inheritance.candidateSlot -cne 'B'){throw 'Legacy settings were not inherited from the matching clean read-only old slot.'}
        }
        $extended.sourceAfter=Guest @'
set -eu
proof=/mnt/elysium-old-configuration-proof
test ! -e "$proof"
mkdir "$proof"
trap 'umount "$proof" 2>/dev/null || true; rmdir "$proof" 2>/dev/null || true' EXIT
mount -t ext4 -o ro,noload /dev/vda2 "$proof"
sha256sum "$proof/etc/config/mwan3" "$proof/etc/config/ddns"
'@
        if($extended.sourceAfter.Replace('/mnt/elysium-old-configuration-proof','') -cne $extended.before){throw 'Old slot settings changed during candidate inheritance.'}
        $extended.bootBefore=Guest 'cat /proc/sys/kernel/random/boot_id'
        $null=& ssh @sshArgs 'sync && reboot' 2>$null
        ManagementLink $false
        try{$extended.wiredAfterRestart=WiredHealth $true}finally{ManagementLink $true}
        $extended.bootAfter=Boot $extended.bootBefore
        Login-UpdateStatus
        $extended.afterRestart=Guest 'sha256sum /etc/config/mwan3 /etc/config/ddns'
        $extended.confirmedAfterRestart=(Update-Api).Content|ConvertFrom-Json
        if($extended.afterRestart -cne $extended.before -or $extended.confirmedAfterRestart.phase -cne 'confirmed' -or $extended.confirmedAfterRestart.current.slot -cne 'B'){throw 'Supplemental configuration or confirmed candidate did not survive reboot.'}
        if($ValidateNativeDdns){Test-NativeDdnsRuntime 'after-candidate-reboot'}
        $extended.status='PASS'
    }
    $taskProof.gateway=Test-ImageGateway 'after-http-update-and-confirmation'
    $taskProof.status='PASS';$taskProof.phase='complete'
}
