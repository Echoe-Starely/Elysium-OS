# Authenticated single-WAN settings gate; uses the existing isolated WAN fixture.
function WanRequest([string]$Path,[string]$Method='GET',[object]$Body=$null){
    $params=@{Uri="http://127.0.0.1:$httpPort$Path";Method=$Method;TimeoutSec=35;SkipHttpErrorCheck=$true;WebSession=$wanSession;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
    if($Method -ne 'GET'){
        $params.ContentType='application/json';$params.Body=$Body|ConvertTo-Json -Depth 10 -Compress
        if($wanCsrf){$params.Headers['X-Elysium-CSRF']=$wanCsrf}
    }
    $result=Invoke-WebRequest @params
    @{status=[int]$result.StatusCode;body=($result.Content|ConvertFrom-Json)}
}
function Test-SingleWanSettings {
    $unauthorized=Http '/api/v1/network/change/connection' 'POST' '{}'
    if($unauthorized.StatusCode -ne 401){throw 'Single WAN changes did not require login.'}
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200 -or !$login.body.authenticated){throw 'Single WAN test login failed.'}
    $wanCsrf=$login.body.csrfToken
    if($wanCsrf -notmatch '^[A-Za-z0-9_-]{43}$'){throw 'Login omitted its bounded request verification token.'}
    $inventory=WanRequest '/api/v1/network/ports'
    $wan=@($inventory.body.ports|Where-Object currentRole -eq 'WAN')
    $lan=@($inventory.body.ports|Where-Object currentRole -eq 'LAN')
    if($wan.Count -ne 1 -or !$lan.Count){throw 'Single WAN test requires one selected WAN and a LAN.'}
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall'
    $foreign=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=@{stableHardwareId=$lan[0].hardwareId;connection=@{type='dhcp'}}}
    if($foreign.status -eq 200 -or $foreign.body.error -eq 'csrf_rejected' -or (Guest 'sha256sum /etc/config/network /etc/config/firewall') -cne $before){throw 'LAN identity was accepted or did not reach the business authorization check.'}
    $bad="test-invalid'credential"
    $invalid=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=@{stableHardwareId=$wan[0].hardwareId;connection=@{type='pppoe';username='fixture';password=$bad}}}
    if($invalid.status -eq 200 -or ($invalid.body|ConvertTo-Json -Compress).Contains($bad) -or (Guest 'sha256sum /etc/config/network /etc/config/firewall') -cne $before){throw 'Invalid PPPoE credentials were accepted, exposed or changed configuration.'}
    $profile=@{stableHardwareId=$wan[0].hardwareId;connection=@{type='staticIpv4';address='10.70.1.200';netmask='255.255.255.0';gateway='10.70.1.2';dnsServers=@('10.70.1.2')}}
    Guest "uci set network.lan.ipaddr='10.99.88.1'"|Out-Null
    $pendingBefore=Guest 'sha256sum /tmp/.uci/network'
    $pending=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=$profile}
    if($pending.status -eq 200 -or (Guest 'sha256sum /etc/config/network /etc/config/firewall') -cne $before -or (Guest 'sha256sum /tmp/.uci/network') -cne $pendingBefore){throw 'Native WAN operation consumed or changed uncommitted external settings.'}
    $lanLive=Guest 'ubus call network.interface.lan status'|ConvertFrom-Json
    if($lanLive.'ipv4-address'[0].address -ne '10.0.11.11'){throw 'Uncommitted LAN settings became live during a rejected operation.'}
    Guest 'uci revert network.lan.ipaddr'|Out-Null
    $changed=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=$profile}
    if($changed.status -ne 200){throw ('Single WAN static configuration failed: '+($changed.body|ConvertTo-Json -Compress -Depth 8))}
    $transaction=$changed.body.change.transactionId
    $end=(Get-Date).AddSeconds(30)
    do{
        $state=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
        if($state.up -and $state.proto -eq 'static' -and $state.'ipv4-address'[0].address -eq '10.70.1.200'){break}
        Start-Sleep -Milliseconds 250
    }while((Get-Date) -lt $end)
    if(!$state.up -or $state.'ipv4-address'[0].address -ne '10.70.1.200'){throw 'Static WAN address did not become usable.'}
    $nonce=[Guid]::NewGuid().ToString('N')
    $echo=Client "wget -T 3 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?$nonce'"|ConvertFrom-Json
    if($echo.nonce -cne $nonce -or $echo.peer -cne '10.70.1.200'){throw 'Static WAN did not forward and translate client traffic.'}
    $undo=WanRequest "/api/v1/network/change/$transaction/undo" 'POST' @{}
    if($undo.status -ne 200){throw 'Single WAN undo was rejected.'}
    if((Guest 'sha256sum /etc/config/network /etc/config/firewall') -cne $before){throw 'Single WAN undo did not restore the original configuration bytes.'}
    $dhcp=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=@{stableHardwareId=$wan[0].hardwareId;connection=@{type='dhcp'}}}
    if($dhcp.status -ne 200){throw ('Single WAN DHCP configuration failed: '+($dhcp.body|ConvertTo-Json -Compress -Depth 8))}
    $end=(Get-Date).AddSeconds(85)
    do{
        $saved=WanRequest '/api/v1/network/change'
        if($saved.body.change.state -eq 'stabilizing' -and $saved.body.change.secondsRemaining -eq 0){
            $saved=WanRequest "/api/v1/network/change/$($dhcp.body.change.transactionId)/complete" 'POST' @{}
        }
        if($saved.body.change.state -eq 'saved'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($saved.body.change.state -ne 'saved'){throw ('Single WAN did not finish the existing safe save window: '+($saved.body|ConvertTo-Json -Compress -Depth 8))}
    $private=Guest 'ls -ln /etc/config/network; if uci -q get network.wan.password >/dev/null || uci -q get network.wan.username >/dev/null; then exit 41; fi'
    [ordered]@{unauthenticatedRejected=$true;lanTargetRejected=$true;invalidCredentialsRedacted=$true;externalPendingStatus=$pending.status;externalPendingPreserved=$true;uncommittedLanStayedInactive=$true;staticClientHttp=$echo;undoRestoredOriginalBytes=$true;dhcpSaved=$true;clientConfirmedAfterUndoWindow=$true;credentialsAbsent=$true;configurationFile=$private}
}
