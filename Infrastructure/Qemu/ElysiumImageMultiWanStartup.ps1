# Both WANs are socket links to an isolated upstream with no Internet access.
function Initialize-ImageSecondWan {
    Upstream @'
set -eu
uci batch <<'CONFIG'
set network.wanb=interface
set network.wanb.device='eth2'
set network.wanb.proto='static'
set network.wanb.ipaddr='10.70.2.2'
set network.wanb.netmask='255.255.255.0'
set dhcp.wanb=dhcp
set dhcp.wanb.interface='wanb'
set dhcp.wanb.start='100'
set dhcp.wanb.limit='20'
set dhcp.wanb.leasetime='10m'
add_list dhcp.wanb.dhcp_option='3,10.70.2.2'
add_list dhcp.wanb.dhcp_option='6,10.70.2.2'
add_list firewall.@zone[1].network='wanb'
commit
CONFIG
ubus call network reload
/etc/init.d/firewall restart
/etc/init.d/dnsmasq restart
# Local responses to the product's fixed WAN health targets, on both links.
for address in 1.0.0.1 1.1.1.1 208.67.222.222 208.67.220.220; do
    ip addr add "$address/32" dev lo
done
echo SECOND_UPSTREAM_READY
'@
}

function Get-MultiWanProof {
    Guest @'
set -eu
iptables -t mangle -S mwan3_hook >/dev/null
ubus call service list '{"name":"mwan3"}'
'@ | ConvertFrom-Json
}

function Wait-MultiWanPath([string]$Subnet,[string]$Stage){
    $start=[Diagnostics.Stopwatch]::StartNew()
    $end=(Get-Date).AddSeconds(75)
    $attempts=0
    $last=''
    do{
        $attempts++
        $nonce=[Guid]::NewGuid().ToString('N')
        try{
            $reply=Client "wget -T 2 -q -O - 'http://198.18.0.10:18080/cgi-bin/echo?$nonce'"|ConvertFrom-Json
            if($reply.nonce -cne $nonce){throw 'Upstream response nonce differs.'}
            if($reply.peer -match ('^'+[regex]::Escape($Subnet)+'\.[0-9]+$')){
                return [ordered]@{stage=$Stage;reply=$reply;attempts=$attempts;elapsedMs=$start.ElapsedMilliseconds}
            }
            $last=$reply.peer
        }catch{$last=$_.Exception.Message}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    $facts.multiWanStartup.runtimeDiagnostics=Guest 'mwan3 status; ip -4 rule; ip -4 route show table all; logread -e mwan3 | tail -35; true'
    throw "Expected WAN path $Subnet during $Stage; last result was $last"
}

function Test-ImageMultiWanStartup {
    $facts.multiWanStartup=[ordered]@{status='RUNNING';phase='factory-default'}
    $proof=$facts.multiWanStartup
    $proof.factory=Guest 'if /etc/init.d/mwan3 enabled; then echo ENABLED; else echo DISABLED; fi; ubus call service list ''{"name":"mwan3"}'''
    if($proof.factory -notmatch '^DISABLED' -or $proof.factory -match 'rtmon_ipv4'){throw 'Factory started multi-WAN without a saved policy.'}
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200 -or !$login.body.authenticated){throw 'Multi-WAN login failed.'}
    $wanCsrf=$login.body.csrfToken
    $ports=(WanRequest '/api/v1/network/ports').body.ports
    $primary=@($ports|Where-Object kernelName -ceq 'eth0')
    $secondary=@($ports|Where-Object kernelName -ceq 'eth3')
    if($ports.Count -ne 4 -or $primary.Count -ne 1 -or $secondary.Count -ne 1){throw 'Multi-WAN fixture has unexpected port inventory.'}
    $roles=@($ports|ForEach-Object{
        @{stableHardwareId=$_.hardwareId;role=if($_.kernelName -in @('eth0','eth3')){'WAN'}else{'LAN'}}
    })
    $body=@{roles=$roles;policy=@{mode='failover';orderedStableHardwareIds=@($primary[0].hardwareId,$secondary[0].hardwareId)};connections=@(
        @{stableHardwareId=$primary[0].hardwareId;connection=@{type='existingInterface';interfaceName='wan'}},
        @{stableHardwareId=$secondary[0].hardwareId;connection=@{type='dhcp'}}
    )}
    $proof.phase='apply-and-undo'
    $proof.before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/mwan3'
    $applied=WanRequest '/api/v1/network/change/uplinks' 'POST' $body
    if($applied.status -ne 200){throw ('Multi-WAN apply failed: '+($applied.body|ConvertTo-Json -Compress))}
    $proof.bridgeDuringTrial=Guest 'uci get network.lan_device.ports'
    if($proof.bridgeDuringTrial -cne 'eth1 eth2'){throw 'The secondary WAN remained in the LAN bridge.'}
    $undo=WanRequest "/api/v1/network/change/$($applied.body.change.transactionId)/undo" 'POST' @{}
    if($undo.status -ne 200 -or (Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/mwan3') -cne $proof.before -or (Guest 'uci get network.lan_device.ports') -cne 'eth1 eth2 eth3'){throw 'Undo did not restore the original LAN bridge and WAN files.'}
    $proof.undoRestoredBytesAndBridge=$true
    $applied=WanRequest '/api/v1/network/change/uplinks' 'POST' $body
    if($applied.status -ne 200){throw ('Multi-WAN apply after undo failed: '+($applied.body|ConvertTo-Json -Compress))}
    ManagementLink $true 'wan-backup-adapter'
    $transaction=$applied.body.change.transactionId
    $proof.phase='confirm-policy'
    $end=(Get-Date).AddSeconds(85)
    do{
        $state=WanRequest '/api/v1/network/change'
        if($state.body.change.state -ceq 'stabilizing' -and $state.body.change.secondsRemaining -eq 0){$state=WanRequest "/api/v1/network/change/$transaction/complete" 'POST' @{}}
        if($state.body.change.state -ceq 'saved'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($state.body.change.state -cne 'saved'){throw 'Multi-WAN did not save after its confirmation period.'}
    $proof.primaryBeforeReboot=Wait-MultiWanPath '10.70.1' 'saved-primary'
    $proof.saved=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/mwan3 /etc/elysium/network-role-state.d/role-plan-*.json'
    $proof.bootBefore=Guest 'cat /proc/sys/kernel/random/boot_id'
    $proof.phase='boot-restoration'
    $null=& ssh @sshArgs 'sync && reboot' 2>$null
    ManagementLink $false
    try{$proof.wiredAfterRestart=WiredHealth $true}finally{ManagementLink $true}
    $proof.bootAfter=Boot $proof.bootBefore
    $proof.startup=Guest 'cat /tmp/elysium-native-network.log'|ConvertFrom-Json
    $proof.procd=Get-MultiWanProof
    if(!$proof.startup.nativeMultiwanStarted -or !$proof.procd.mwan3.instances.rtmon_ipv4.running){throw 'Saved multi-WAN service did not start before the network.'}
    $proof.trackers=@($proof.procd.mwan3.instances.PSObject.Properties|Where-Object {$_.Name -like 'track_*' -and $_.Value.running}|ForEach-Object Name)
    if($proof.trackers.Count -lt 2){throw 'Saved multi-WAN startup did not launch both trackers.'}
    $proof.primaryAfterReboot=Wait-MultiWanPath '10.70.1' 'reboot-primary'
    $proof.phase='cable-failover'
    ManagementLink $false 'wan-adapter'
    try{
        if((Client 'wget -T 2 -q -O - http://10.0.11.11/healthz') -notmatch '"status":"ok"'){throw 'WAN outage interrupted LAN management.'}
        $proof.secondaryDuringOutage=Wait-MultiWanPath '10.70.2' 'primary-unplugged'
        $proof.lanDnsDuringOutage=Client 'nslookup -type=A elysium-fixture.example.org 10.0.11.11'
        if($proof.lanDnsDuringOutage -notmatch '198\.18\.0\.10'){throw 'Backup WAN did not provide working LAN DNS.'}
    }finally{ManagementLink $true 'wan-adapter'}
    $proof.primaryRecovered=Wait-MultiWanPath '10.70.1' 'primary-reconnected'
    $proof.after=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/mwan3 /etc/elysium/network-role-state.d/role-plan-*.json'
    if($proof.saved -cne $proof.after -or (Guest 'uci get network.lan_device.ports') -cne 'eth1 eth2'){throw 'Reboot or failover changed the saved multi-WAN configuration.'}
    $proof.phase='complete';$proof.status='PASS'
}
