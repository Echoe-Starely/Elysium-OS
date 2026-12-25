function Test-ImageManagementRestart([string]$Stage){
    if(!$facts.Contains('managementRestart')){$facts.managementRestart=[ordered]@{status='RUNNING';receipts=@();postBoot=@();gateways=@()}}
    $proof=$facts.managementRestart
    function Management-Request([string]$Path,[string]$Method='GET',[string]$Body='', [switch]$Anonymous, [switch]$NoCsrf, [string]$Origin="http://127.0.0.1:$httpPort"){
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        if(!$Anonymous){$session.Cookies=$script:secureSession.Cookies}
        $params=@{Uri="http://127.0.0.1:$httpPort/api/v1/system/$Path";Method=$Method;WebSession=$session;Headers=@{Origin=$Origin};SkipHttpErrorCheck=$true;TimeoutSec=10}
        if($Method -in @('POST','PUT')){
            $params.ContentType='application/json'
            $params.Body=$Body
            if(!$Anonymous -and !$NoCsrf){$params.Headers['X-Elysium-CSRF']=$script:secureCsrf}
        }
        Invoke-WebRequest @params
    }
    function Management-Boot {
        $response=Management-Request boot
        if($response.StatusCode -ne 200){throw 'Management boot observation failed.'}
        $response.Content|ConvertFrom-Json
    }
    if($Stage -in @('reject-prepared','reject-scheduled')){
        $response=Management-Request restart POST '{}'
        $result=@{status=[int]$response.StatusCode;code=($response.Content|ConvertFrom-Json).error}
        if($result.status -ne 409 -or $result.code -cne 'system_mutation_busy'){throw ('Ordinary restart did not respect the update barrier: '+$response.Content)}
        $proof[$Stage]=$result
        return
    }
    if($Stage -ceq 'enter-safe'){
        $proof.initialRestart=(Management-Request restart).Content|ConvertFrom-Json
        $proof.refusals=[ordered]@{
            readAnonymous=(Management-Request restart -Anonymous).StatusCode
            writeAnonymous=(Management-Request restart POST '{}' -Anonymous).StatusCode
            csrf=(Management-Request restart POST '{}' -NoCsrf).StatusCode
            origin=(Management-Request restart POST '{}' -Origin 'http://foreign.invalid').StatusCode
            body=(Management-Request restart POST '{"command":"restart"}').StatusCode
            array=(Management-Request restart POST '[]').StatusCode
            method=(Management-Request restart DELETE).StatusCode
        }
        $r=$proof.refusals
        if($r.readAnonymous -ne 401 -or $r.writeAnonymous -ne 401 -or $r.csrf -ne 403 -or $r.origin -ne 403 -or $r.body -ne 400 -or $r.array -ne 400 -or $r.method -ne 405 -or $null -ne $proof.initialRestart.task){throw 'Restart admission did not enforce permissions and exact input.'}
    }
    $want=if($Stage -ceq 'enter-safe'){'safe'}else{'normal'}
    $from=if($Stage -ceq 'enter-safe'){'normal'}else{'safe'}
    $initial=Management-Boot
    if($initial.currentMode -cne $from -or $initial.nextMode -cne $from){throw 'Boot state before restart differs from the requested scenario.'}
    $response=Management-Request boot PUT (@{mode=$want}|ConvertTo-Json -Compress)
    $scheduled=$response.Content|ConvertFrom-Json
    if($response.StatusCode -ne 200 -or $scheduled.currentMode -cne $from -or $scheduled.nextMode -cne $want -or !$scheduled.restartRequired){throw 'Mode selection must wait for a restart.'}
    $response=Management-Request restart POST '{}'
    $admission=$response.Content|ConvertFrom-Json
    if($response.StatusCode -ne 202 -or $admission.schemaVersion -ne 1 -or $admission.task.state -cne 'accepted' -or $admission.task.id -notmatch '^[0-9a-f]{64}$' -or $null -ne $admission.task.error){throw ('Restart was not accepted: '+$response.Content)}
    $proof.receipts+=,$admission
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    Secure-Login
    Assert-SshClosed
    $restored=Management-Boot
    if($restored.currentMode -cne $want -or $restored.nextMode -cne $want -or $restored.restartRequired -or $restored.optionalContainersSuppressed -cne ($want -ceq 'safe')){throw 'Management restart did not enter the selected mode.'}
    $task=Management-Request restart
    if($task.StatusCode -ne 200 -or $null -ne ($task.Content|ConvertFrom-Json).task){throw 'New boot inherited a process-local restart task.'}
    $proof.postBoot+=,@{mode=$restored;identity=(Secure-Status).current;task=($task.Content|ConvertFrom-Json)}
    Secure-Gateway
    $proof.gateways+=,$facts.secureDefault.gateways[-1]
    if($Stage -ceq 'restore-normal'){$proof.status='PASS'}
}
