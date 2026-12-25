# DDNS service lifecycle only: isolated fake credentials, no provider update claim.
function Get-NativeDdnsStartup {
    Guest 'if /etc/init.d/ddns enabled; then echo ENABLED; else echo DISABLED; fi'
}
function Get-NativeDdnsInstance {
    $raw=Guest 'ubus call service list ''{"name":"ddns"}'''
    $services=$raw|ConvertFrom-Json
    $entry=$services.ddns.instances.ely_ddns_ddnsfixture
    if($entry -and $entry.running -and [int]$entry.pid -gt 1){return [int]$entry.pid}
    0
}
function Wait-NativeDdnsInstance {
    $end=(Get-Date).AddSeconds(45)
    do{
        $instance=Get-NativeDdnsInstance
        if($instance -gt 1){return $instance}
        Start-Sleep -Milliseconds 300
    }while((Get-Date) -lt $end)
    $facts.nativeDdns.serviceFailure=Guest 'cat /tmp/elysium-native-network.log 2>/dev/null; ubus call service list ''{"name":"ddns"}''; logread -e ddns | tail -30'
    throw 'The native DDNS service did not start.'
}
function Initialize-NativeDdnsFixture {
    $facts.nativeDdns=[ordered]@{status='RUNNING';scope='native-api-commit-undo-boot-link-and-upgrade-lifecycle-only';providerUpdateAccepted=$false;phases=@()}
    $proof=$facts.nativeDdns
    $proof.sourceHasStartupCapability=(Guest 'if test -f /usr/share/elysium/native-network-services-v1; then echo YES; else echo NO; fi') -ceq 'YES'
    function Ddns-Request([string]$Path,[object]$Body){
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort$Path" -Method POST -ContentType application/json -Body ($Body|ConvertTo-Json -Depth 10 -Compress) -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:updateStatusCsrf} -SkipHttpErrorCheck -TimeoutSec 35
        if($response.StatusCode -ne 200){throw ('Native DDNS request failed: '+$response.Content)}
        $response.Content|ConvertFrom-Json
    }
    $body=@{settings=@{routes=@();portForwards=@();vpn=@();dynamicDns=@(@{id='ddnsfixture';label='DDNS fixture';enabled=$true;provider='duckDns';hostname='router.elysium-fixture.example.org';username='fixture';secret=@{mode='replace';value='fixture-token'}})}}
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns'
    if((Get-NativeDdnsStartup) -cne 'DISABLED'){throw 'Factory DDNS startup was unexpectedly enabled.'}
    $applied=Ddns-Request '/api/v1/network/access' $body
    if((Get-NativeDdnsStartup) -cne 'DISABLED'){throw 'An unconfirmed DDNS change left autostart enabled.'}
    $null=Ddns-Request "/api/v1/network/change/$($applied.change.transactionId)/undo" @{}
    if((Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns') -cne $before -or (Get-NativeDdnsStartup) -cne 'DISABLED'){throw 'DDNS undo did not restore its original settings and startup state.'}
    $proof.undoPreservedBytesAndStartup=$true
    $applied=Ddns-Request '/api/v1/network/access' $body
    $end=(Get-Date).AddSeconds(85)
    do{
        $reply=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/network/change" -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
        if($reply.StatusCode -ne 200){throw 'DDNS confirmation status was unavailable.'}
        $state=$reply.Content|ConvertFrom-Json
        if($state.change.state -ceq 'stabilizing' -and $state.change.secondsRemaining -eq 0){$state=Ddns-Request "/api/v1/network/change/$($applied.change.transactionId)/complete" @{}}
        if($state.change.state -ceq 'saved'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($state.change.state -cne 'saved'){throw 'Native DDNS did not complete the existing safe save window.'}
    $proof.startupAfterCommit=Get-NativeDdnsStartup
    $expected=if($proof.sourceHasStartupCapability){'ENABLED'}else{'DISABLED'}
    if($proof.startupAfterCommit -cne $expected){throw 'Committed DDNS startup differs from its source capability.'}
    # Keep the stock worker alive using only fixture settings on the isolated WAN.
    # Private WAN addresses and unreachable providers are not real DDNS acceptance.
    $null=Guest @'
set -eu
uci set ddns.ely_ddns_ddnsfixture.allow_local_ip='1'
uci set ddns.ely_ddns_ddnsfixture.retry_interval='1'
uci set ddns.ely_ddns_ddnsfixture.retry_unit='seconds'
uci set ddns.ely_ddns_ddnsfixture.retry_max_count='0'
uci commit ddns
/etc/init.d/ddns restart
'@
    $proof.workerBeforeRestart=Wait-NativeDdnsInstance
    $proof.configurationBeforeSourceRestart=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns'
    $proof.bootBefore=Guest 'cat /proc/sys/kernel/random/boot_id'
    # Reproduce a saved profile whose startup flag was lost by the old version.
    $null=Guest '/etc/init.d/ddns disable; sync'
    $null=& ssh @sshArgs 'reboot' 2>$null
    ManagementLink $false
    try{$proof.wiredAfterSourceRestart=WiredHealth $true}finally{ManagementLink $true}
    $proof.bootAfter=Boot $proof.bootBefore
    Login-UpdateStatus
    $proof.startupAfterSourceRestart=Get-NativeDdnsStartup
    if($proof.startupAfterSourceRestart -cne $expected -or (Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns') -cne $proof.configurationBeforeSourceRestart){throw 'Source startup restoration changed configuration or failed its capability check.'}
    if($proof.sourceHasStartupCapability){$proof.workerAfterSourceRestart=Wait-NativeDdnsInstance}
    $proof.sourceGateway=Test-ImageGateway 'after-native-ddns-source-restart'
}
function Test-NativeDdnsRuntime([string]$Phase,[switch]$Reconnect){
    $proof=$facts.nativeDdns
    $entry=[ordered]@{phase=$Phase;startup=Get-NativeDdnsStartup;worker=Wait-NativeDdnsInstance}
    if($entry.startup -cne 'ENABLED'){throw 'Candidate did not restore DDNS autostart.'}
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns'
    if($Reconnect){
        ManagementLink $false 'wan-adapter'
        try{
            if((Client 'wget -T 2 -q -O - http://10.0.11.11/healthz') -notmatch '"status":"ok"'){throw 'DDNS link outage interrupted LAN management.'}
            $end=(Get-Date).AddSeconds(20)
            do{$running=Get-NativeDdnsInstance;if(!$running){break};Start-Sleep -Milliseconds 300}while((Get-Date) -lt $end)
            if($running){throw 'DDNS worker did not stop on WAN loss.'}
            $entry.workerStoppedOnWanLoss=$true
        }finally{ManagementLink $true 'wan-adapter'}
        $entry.workerAfterWanRecovery=Wait-NativeDdnsInstance
        if($entry.workerAfterWanRecovery -eq $entry.worker){throw 'DDNS did not start a new worker after WAN recovery.'}
        $entry.gateway=Test-ImageGateway 'after-native-ddns-link-recovery'
    }
    if((Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns') -cne $before){throw 'DDNS service recovery rewrote persistent settings.'}
    $entry.configurationUnchanged=$true
    $proof.phases+=,$entry
    if($Phase -ceq 'after-candidate-reboot'){$proof.status='PASS'}
}
