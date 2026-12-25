# Failure paths use only the temporary isolated PPP peer, never production credentials.
function Test-ImagePppoeFaults {
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200){throw 'PPPoE fault test login failed.'}
    $wanCsrf=$login.body.csrfToken
    $inventory=WanRequest '/api/v1/network/ports'
    $wan=@($inventory.body.ports|Where-Object currentRole -eq 'WAN')
    if($wan.Count -ne 1){throw 'Expected one selected WAN.'}
    $options=Guest 'uci -q get network.wan.pppd_options'
    if($options -cne 'lcp-restart 1 lcp-max-configure 30 lcp-max-terminate 6'){throw 'The expected bounded LCP profile is not installed.'}
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    $originalSource=Guest 'sha256sum /usr/sbin/pppd /usr/lib/pppd/2.5.2/pppoe.so'
    $null=Guest 'ubus call network.interface.wan down'
    $null=Upstream @'
set -eu
n=0
while pidof pppd >/dev/null; do n=$((n+1)); [ "$n" -lt 100 ] || exit 61; /tmp/elysium-ppp-observer pause 25; done
cat >/tmp/elysium-freeze-next.sh <<'SCRIPT'
#!/bin/sh
end=$(($( /tmp/elysium-ppp-observer now )+15000000000))
while [ "$(/tmp/elysium-ppp-observer now)" -lt "$end" ]; do
    child=$(pidof pppd)
    if [ -n "$child" ]; then
        set -- $child
        [ "$#" -eq 1 ] || exit 62
        kill -STOP "$1"
        printf '%s\n' "$1" >/tmp/elysium-frozen-peer.pid
        exit 0
    fi
    /tmp/elysium-ppp-observer pause 1
done
exit 63
SCRIPT
chmod 0700 /tmp/elysium-freeze-next.sh
sh /tmp/elysium-freeze-next.sh >/tmp/elysium-freeze-next.log 2>&1 </dev/null &
'@
    $hang=[ordered]@{status='RUNNING';kind='unresponsive-LCP-peer';samples=@()}
    $frozen=$false
    try{
        $response=WanRequest '/api/v1/network/uplinks/reconnect' 'POST' @{stableHardwareId=$wan[0].hardwareId}
        if($response.status -ne 200){throw 'Unresponsive-peer reconnect request was rejected.'}
        $end=(Get-Date).AddSeconds(4)
        do{
            $mark=Upstream 'if test -s /tmp/elysium-frozen-peer.pid; then cat /tmp/elysium-frozen-peer.pid; else echo WAIT; fi'
            if($mark -match '^\d+$'){$frozen=$true;break}
            Start-Sleep -Milliseconds 25
        }while((Get-Date) -lt $end)
        if(!$frozen){throw 'Failed to freeze the isolated peer before negotiation.'}
        $start=[Diagnostics.Stopwatch]::StartNew()
        $observedPending=$false;$ended=$false
        $initialProcess=''
        do{
            $state=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
            $processes=Guest 'pidof pppd || true'
            $count=@($processes -split '\s+'|Where-Object {$_}).Count
            if(!$initialProcess -and $count){$initialProcess=$processes}
            $hang.samples+=@{milliseconds=$start.ElapsedMilliseconds;up=$state.up;pending=$state.pending;pppdProcesses=$count;processIds=$processes;errorCodes=@($state.errors|ForEach-Object code)}
            if($state.up -or $count -gt 1){throw 'Unresponsive peer became online or created overlapping PPP processes.'}
            if($state.pending){$observedPending=$true}
            if($observedPending -and (!$state.pending -or !$count -or $processes -cne $initialProcess)){$ended=$true;break}
            Start-Sleep -Milliseconds 500
        }while($start.Elapsed.TotalSeconds -lt 38)
        $start.Stop()
        if(!$observedPending -or !$ended -or $start.Elapsed.TotalSeconds -lt 25){throw 'LCP negotiation did not retain its bounded nominal failure window.'}
        $lan=Client 'wget -T 2 -q -O - http://10.0.11.11/healthz'
        if($lan -notmatch '"status":"ok"'){throw 'Unresponsive WAN interrupted LAN management.'}
        $hang.elapsedMilliseconds=$start.ElapsedMilliseconds;$hang.originalProcessEnded=$true;$hang.lanStayedReachable=$true;$hang.status='PASS'
    }catch{$hang.status='FAILED';$hang.error=($_|Out-String).Trim();throw}finally{
        if($frozen){$null=Upstream 'pid=$(cat /tmp/elysium-frozen-peer.pid); kill -CONT "$pid" 2>/dev/null || true; kill -TERM "$pid" 2>/dev/null || true'}
        $hang|ConvertTo-Json -Depth 10|Set-Content -LiteralPath "$case/pppoe-unresponsive-peer.json" -Encoding utf8NoBOM
    }
    # Let the original netifd recovery finish instead of racing it with another down/up.
    $null=Test-ImagePppoeConnectivity 'after-unresponsive-peer'
    $bad=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=@{stableHardwareId=$wan[0].hardwareId;connection=@{type='pppoe';username='elysium-fixture';password='fixture-wrong-secret'}}}
    if($bad.status -ne 200){throw 'Could not exercise the wrong-credential protocol path.'}
    $failure=$null;$end=(Get-Date).AddSeconds(15)
    do{
        $state=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
        if($state.up){Start-Sleep -Milliseconds 100;continue}
        if(($state.errors|ConvertTo-Json -Depth 4 -Compress) -match 'AUTH|PASSWORD'){$failure=$state;break}
        Start-Sleep -Milliseconds 250
    }while((Get-Date) -lt $end)
    if(!$failure){throw 'Wrong PPP credentials were not reported as an authentication failure.'}
    $view=WanRequest '/api/v1/network/uplinks'
    $serialized=$view.body|ConvertTo-Json -Depth 10 -Compress
    if($serialized.Contains('fixture-wrong-secret')){throw 'PPP failure status exposed credentials.'}
    $undo=WanRequest "/api/v1/network/change/$($bad.body.change.transactionId)/undo" 'POST' @{}
    if($undo.status -ne 200){throw 'Wrong-credential settings could not be undone.'}
    $restored=Test-ImagePppoeConnectivity 'after-authentication-failure-undo'
    $after=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    if($before -cne $after -or $originalSource -cne (Guest 'sha256sum /usr/sbin/pppd /usr/lib/pppd/2.5.2/pppoe.so')){throw 'Failure handling changed persistent configuration or the native PPP provider.'}
    @{status='PASS';unresponsivePeer=$hang;authenticationFailure=$failure;failureStatusRedacted=$true;undoRestoredOriginalBytes=$true;pppProviderUnchanged=$true;recoveredConnectivity=$restored}
}
