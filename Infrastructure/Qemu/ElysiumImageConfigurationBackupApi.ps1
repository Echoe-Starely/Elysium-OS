function Test-ImageConfigurationBackupApi([switch]$AfterReset) {
    $uri="http://127.0.0.1:$httpPort/api/v1/system/configuration/recovery-points"
    function Invoke-RecoveryPoints([string]$Method='GET',[string]$Token=$script:secureCsrf,[string]$Origin="http://127.0.0.1:$httpPort",[string]$Body='') {
        $headers=@{Origin=$Origin}
        if($Token){$headers['X-Elysium-CSRF']=$Token}
        $requestSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $requestSession.Cookies=$script:secureSession.Cookies
        $params=@{Uri=$uri;Method=$Method;WebSession=$requestSession;Headers=$headers;SkipHttpErrorCheck=$true;TimeoutSec=12}
        if($Body){$params.Body=$Body;$params.ContentType='application/json'}
        Invoke-WebRequest @params
    }
    if($AfterReset){
        $proof=$facts.configurationBackupApi
        $listed=Invoke-RecoveryPoints
        if($listed.StatusCode -ne 200 -or $listed.Content -cne $proof.savedList){throw 'Configuration point metadata changed after reboot.'}
        $proof.rebootList=$listed.Content
        $proof.status='PASS'
        return
    }
    $facts.configurationBackupApi=[ordered]@{status='RUNNING'}
    $proof=$facts.configurationBackupApi
    $anonymous=Invoke-WebRequest -Uri $uri -SkipHttpErrorCheck -TimeoutSec 10
    $proof.anonymous=[int]$anonymous.StatusCode
    $empty=Invoke-RecoveryPoints
    $proof.empty=$empty.Content|ConvertFrom-Json
    if($proof.anonymous -ne 401 -or $empty.StatusCode -ne 200 -or $proof.empty.schemaVersion -ne 1 -or @($proof.empty.points).Count -ne 0){throw 'Recovery point listing did not enforce login or fresh-store state.'}
    $proof.missingCsrf=[int](Invoke-RecoveryPoints -Method POST -Token '').StatusCode
    $proof.wrongOrigin=[int](Invoke-RecoveryPoints -Method POST -Origin 'http://fixture.invalid').StatusCode
    $proof.unexpectedBody=[int](Invoke-RecoveryPoints -Method POST -Body '{"path":"unused"}').StatusCode
    $proof.unsupportedMethod=[int](Invoke-RecoveryPoints -Method DELETE).StatusCode
    if($proof.missingCsrf -ne 403 -or $proof.wrongOrigin -ne 403 -or $proof.unexpectedBody -ne 400 -or $proof.unsupportedMethod -ne 405 -or (Invoke-RecoveryPoints).Content -cne $empty.Content){throw 'Rejected configuration backup requests changed the store.'}
    $created=Invoke-RecoveryPoints -Method POST
    $proof.created=$created.Content|ConvertFrom-Json
    $point=$proof.created.point
    if($created.StatusCode -ne 200 -or $proof.created.schemaVersion -ne 1 -or $point.id -cne '00000000000000000001' -or $point.createdAtEpochSeconds -le 0 -or $point.fileCount -lt 9 -or $point.configurationSha256 -cnotmatch '^[0-9a-f]{64}$'){throw 'Configuration backup returned invalid metadata.'}
    if(@($point.PSObject.Properties.Name).Count -ne 4 -or @($proof.created.PSObject.Properties.Name).Count -ne 2){throw 'Configuration backup returned more than the approved metadata.'}
    $repeat=Invoke-RecoveryPoints -Method POST
    $proof.duplicateReused=$repeat.StatusCode -eq 200 -and $repeat.Content -ceq $created.Content
    $listed=Invoke-RecoveryPoints
    $proof.savedList=$listed.Content
    $points=($listed.Content|ConvertFrom-Json).points
    if(!$proof.duplicateReused -or $listed.StatusCode -ne 200 -or @($points).Count -ne 1 -or ($points[0]|ConvertTo-Json -Compress) -cne ($point|ConvertTo-Json -Compress)){throw 'Configuration backup list or deduplication differs.'}
    $proof.noStore=($listed.Headers['Cache-Control'] -contains 'no-store')
    if(!$proof.noStore){throw 'Recovery point metadata is cacheable.'}
}
