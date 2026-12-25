function Test-ImageConfigurationRestoreApi {
    $facts.configurationRestoreApi=[ordered]@{status='RUNNING';phase='create-point';tasks=@();gateways=@()}
    $proof=$facts.configurationRestoreApi
    function Restore-Progress([string]$Phase){
        $proof.phase=$Phase
        @{phase=$Phase;updatedAt=(Get-Date -Format o)}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $case 'restore-api-progress.json') -Encoding utf8NoBOM
    }
    $root="http://127.0.0.1:$httpPort"
    $prefix='/api/v1/system/configuration'
    $key='00000000000000000001'
    Restore-Progress 'create-point'
    function Restore-Request([string]$Path,[string]$Method='GET',[object]$Body=$null,[switch]$Anonymous,[switch]$NoCsrf,[string]$Origin=$root){
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$session.Cookies=$script:secureSession.Cookies}
        $params=@{Uri=$root+$Path;Method=$Method;WebSession=$session;Headers=@{Origin=$Origin};SkipHttpErrorCheck=$true;TimeoutSec=12}
        if($Method -eq 'POST'){
            if($null -ne $Body){$params.Body=$Body|ConvertTo-Json -Compress -Depth 12;$params.ContentType='application/json'}
            if(!$NoCsrf -and !$Anonymous){$params.Headers['X-Elysium-CSRF']=$script:secureCsrf}
        }
        $res=Invoke-WebRequest @params
        @{status=[int]$res.StatusCode;body=($res.Content|ConvertFrom-Json)}
    }
    function Restore-State {
        $res=Restore-Request "$prefix/restore-status"
        if($res.status -ne 200){throw 'Restore status could not be read.'}
        $res.body
    }
    function Restore-Login([string]$Password='restore-123'){
        $script:secureSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $res=Restore-Request '/api/v1/auth/login' POST @{username='Elysium';password=$Password} -NoCsrf
        if($res.status -ne 200 -or !$res.body.authenticated){throw 'Administrator login did not survive restore.'}
        $script:secureCsrf=$res.body.csrfToken
    }
    function Restore-Gateway {
        Secure-Gateway
        $proof.gateways+=,$facts.secureDefault.gateways[-1]
    }
    function Get-HomeFixture {
        $res=Restore-Request '/api/v1/network/home'
        if($res.status -ne 200 -or $res.body.settings.routerAddress -cne '10.0.11.11' -or $res.body.settings.addressAssignment.mode -cne 'automatic'){throw 'Unexpected default home network.'}
        $res.body.settings
    }
    $point=Restore-Request "$prefix/recovery-points" POST
    if($point.status -ne 200 -or $point.body.point.id -cne $key){throw 'Restore point creation failed.'}
    $proof.point=$point.body.point
    $proof.initial=Restore-State
    $proof.before=(Get-HomeFixture).addressAssignment.leaseHours
    $settings=Get-HomeFixture
    $settings.addressAssignment.leaseHours=if($proof.before -eq 12){24}else{12}
    $proof.changed=$settings.addressAssignment.leaseHours
    try{
        $changeRequest=Restore-Request '/api/v1/network/home' POST @{settings=$settings}
    }catch [System.Net.Http.HttpRequestException]{}
    if($changeRequest -and $changeRequest.status -ne 200){throw ('DHCP fixture change was refused: '+($changeRequest|ConvertTo-Json -Compress))}
    # A live network reload can close the response, then reconnect with the same lease address.
    $end=(Get-Date).AddSeconds(75)
    do{
        try{
            $change=Restore-Request '/api/v1/network/change'
            if($change.status -eq 200 -and $change.body.change.state -ceq 'stabilizing' -and $change.body.change.secondsRemaining -eq 0){$change=Restore-Request "/api/v1/network/change/$($change.body.change.transactionId)/complete" POST @{}}
            if($change.status -eq 200 -and $change.body.change.state -ceq 'saved'){break}
        }catch{}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($change.body.change.state -cne 'saved' -or (Get-HomeFixture).addressAssignment.leaseHours -ne $proof.changed){throw 'Restore fixture did not commit the changed DHCP settings.'}
    Restore-Gateway
    $changed=Restore-Request '/api/v1/auth/credentials' POST @{currentPassword='abc123';username='Elysium';newPassword='restore-123'}
    if($changed.status -ne 200){throw 'Restore fixture could not change the current administrator password.'}
    Restore-Login
    Restore-Progress 'upload'
    $signedPath=(Resolve-Path -LiteralPath $SecureUpdateManifest).ProviderPath
    $signed=Get-Content -LiteralPath $signedPath -Raw|ConvertFrom-Json
    $bundle=Join-Path (Split-Path -Parent $signedPath) $signed.bundle.filename
    if((Digest $bundle) -cne $signed.bundle.sha256){throw 'Restore input differs from signed manifest.'}
    $hash=$signed.manifestSha256
    $proof.manifestSha256=$hash
    $res=Invoke-WebRequest -Uri "$root/api/v1/system/update/upload" -Method POST -ContentType application/octet-stream -InFile $bundle -WebSession $script:secureSession -Headers @{Origin=$root;'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 360
    if($res.StatusCode -ne 201 -or ($res.Content|ConvertFrom-Json).manifestSha256 -cne $hash){throw 'Signed restore package upload failed.'}
    function Invoke-RestoreTask([string]$Action,[string]$Point=$key,[string]$Manifest=$hash,[string]$Outcome='succeeded',[switch]$Ordinary,[switch]$AdmissionOnly){
        $path=if($Ordinary){'/api/v1/system/update/task'}else{"$prefix/restore-task"}
        $intent=@{action=$Action;manifestSha256=$Manifest}
        if(!$Ordinary){$intent.recoveryPointId=$Point}
        $res=Restore-Request $path POST $intent
        if($res.status -ne 202 -or $res.body.task.action -cne $Action -or $res.body.task.state -cne 'accepted' -or $res.body.task.manifestSha256 -cne $Manifest -or (!$Ordinary -and $res.body.task.recoveryPointId -cne $Point)){throw ('Restore task was not admitted: '+($res|ConvertTo-Json -Compress))}
        if($AdmissionOnly){$proof.tasks+=,$res.body.task;return $res.body.task}
        $admitted=$res.body.task.id
        $end=(Get-Date).AddSeconds(120)
        do{
            $current=Restore-Request $path
            $task=$current.body.task
            if($current.status -ne 200 -or $task.id -cne $admitted){throw 'Task identity changed during restore.'}
            if($task.state -cin @('succeeded','failed')){
                if($task.state -cne $Outcome){throw ('Unexpected restore result: '+($task|ConvertTo-Json -Compress))}
                $proof.tasks+=,$task
                return $task
            }
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Restore task timed out.'
    }
    Restore-Progress 'refusals'
    $intent=@{action='prepare';manifestSha256=$hash;recoveryPointId=$key}
    $proof.refusals=@{
        anonymous=(Restore-Request "$prefix/restore-task" POST $intent -Anonymous).status
        missingCsrf=(Restore-Request "$prefix/restore-task" POST $intent -NoCsrf).status
        origin=(Restore-Request "$prefix/restore-task" POST $intent -Origin 'http://foreign.invalid').status
        input=(Restore-Request "$prefix/restore-task" POST @{action='prepare';manifestSha256=$hash;recoveryPointId='../invalid'}).status
        ordinaryInput=(Restore-Request '/api/v1/system/update/task' POST $intent).status
    }
    if($proof.refusals.anonymous -ne 401 -or $proof.refusals.missingCsrf -ne 403 -or $proof.refusals.origin -ne 403 -or $proof.refusals.input -ne 400 -or $proof.refusals.ordinaryInput -ne 400){throw 'Restore permission and input refusals differ.'}
    $null=Invoke-RestoreTask prepare -Manifest ('0'*64) -Outcome failed
    $null=Invoke-RestoreTask prepare -Point '00000000000000000002' -Outcome failed
    if((Secure-Status).phase -cne 'idle' -or (Get-HomeFixture).addressAssignment.leaseHours -ne $proof.changed){throw 'Failed preparation changed the running settings.'}
    Restore-Progress 'prepare-and-arm'
    $proof.unprivilegedViews=@{task=(Restore-Request "$prefix/restore-task" -Anonymous).status;status=(Restore-Request "$prefix/restore-status" -Anonymous).status}
    if($proof.unprivilegedViews.task -ne 401 -or $proof.unprivilegedViews.status -ne 401){throw 'Unauthenticated restore observation was allowed.'}
    $null=Invoke-RestoreTask prepare
    $proof.prepared=Restore-State
    if($proof.prepared.phase -cne 'prepared' -or $proof.prepared.operation.recoveryPointId -cne $key -or $proof.prepared.operation.manifestSha256 -cne $hash){throw 'Prepared status did not identify the restore.'}
    $null=Invoke-RestoreTask schedule -Ordinary -Outcome failed
    $null=Invoke-RestoreTask schedule -Point '00000000000000000002' -Outcome failed
    $null=Invoke-RestoreTask cancel -Ordinary -Outcome failed
    $null=Invoke-RestoreTask schedule
    $proof.armed=Restore-State
    if($proof.armed.phase -cne 'awaitingBoot' -or $proof.armed.operation.recoveryPointId -cne $key){throw 'Restore was not scheduled.'}
    $null=Invoke-RestoreTask restart -Ordinary -Outcome failed
    $null=Invoke-RestoreTask restart -Point '00000000000000000002' -Outcome failed
    Restore-Progress 'try-without-wan'
    Restore-Gateway
    ManagementLink $false 'wan-adapter'
    try{
        $null=Invoke-RestoreTask restart -AdmissionOnly
        ManagementLink $false
        try{$null=WiredHealth $true}finally{ManagementLink $true}
        Restore-Login
        Assert-SshClosed
        $proof.unhealthy=Secure-Status
        if($proof.unhealthy.current.slot -cne 'B' -or $proof.unhealthy.phase -cne 'trial' -or (Get-HomeFixture).addressAssignment.leaseHours -ne $proof.before){throw 'Expected restored settings on the unhealthy trial slot.'}
        ManagementLink $false
        try{$null=WiredHealth $true}finally{ManagementLink $true}
        Restore-Login
        Assert-SshClosed
        $proof.fallback=Secure-Status
        if($proof.fallback.current.slot -cne 'A' -or (Get-HomeFixture).addressAssignment.leaseHours -ne $proof.changed){throw 'Unhealthy restore did not recover the existing slot and its configuration.'}
    }finally{ManagementLink $true 'wan-adapter'}
    $end=(Get-Date).AddSeconds(60)
    do{try{Restore-Gateway;break}catch{if((Get-Date) -ge $end){throw};Start-Sleep -Milliseconds 500}}while($true)
    $null=Invoke-RestoreTask cancel
    $proof.cancelled=Restore-State
    if($proof.cancelled.phase -cne 'idle' -or $null -ne $proof.cancelled.operation){throw 'Restore cancellation did not clear the previous trial.'}
    Restore-Progress 'retry-with-wan'
    $null=Invoke-RestoreTask prepare
    $null=Invoke-RestoreTask schedule
    $null=Invoke-RestoreTask restart -AdmissionOnly
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    Restore-Login
    Assert-SshClosed
    $end=(Get-Date).AddSeconds(65)
    do {$proof.confirmed=Secure-Status;if($proof.confirmed.phase -ceq 'confirmed'){break};Start-Sleep -Milliseconds 500}while((Get-Date) -lt $end)
    if($proof.confirmed.current.slot -cne 'B' -or $proof.confirmed.current.releaseCounter -cne [string]$signed.manifest.releaseCounter -or $proof.confirmed.phase -cne 'confirmed' -or (Get-HomeFixture).addressAssignment.leaseHours -ne $proof.before){throw 'Healthy restore did not confirm with saved DHCP settings.'}
    $proof.confirmedRestore=Restore-State
    if($proof.confirmedRestore.phase -cne 'confirmed' -or $proof.confirmedRestore.operation.recoveryPointId -cne $key -or $proof.confirmedRestore.operation.manifestSha256 -cne $hash){throw 'Confirmed restore lost its public identity.'}
    Restore-Gateway
    $proof.finalPoint=(Restore-Request "$prefix/recovery-points").body.points[0]
    if(($proof.finalPoint|ConvertTo-Json -Compress) -cne ($proof.point|ConvertTo-Json -Compress) -or (Digest $bundle) -cne $signed.bundle.sha256){throw 'Recovery point metadata or source bundle changed.'}
    $response=Restore-Request '/api/v1/system/restart' POST @{}
    if($response.status -ne 202){throw 'The confirmed restored system could not request a regular restart.'}
    $proof.finalRestart=$response.body
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    Restore-Login
    Assert-SshClosed
    $proof.finalStatus=Secure-Status
    $proof.finalLease=(Get-HomeFixture).addressAssignment.leaseHours
    if($proof.finalStatus.current.slot -cne 'B' -or $proof.finalStatus.phase -cne 'confirmed' -or $proof.finalLease -ne $proof.before){throw 'Restored settings did not survive another ordinary restart.'}
    Restore-Gateway
    Restore-Progress 'complete'
    $proof.status='PASS'
}
