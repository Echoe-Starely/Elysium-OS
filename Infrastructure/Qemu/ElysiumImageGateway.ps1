# Isolated WAN fixture for Test-ElysiumImage.ps1; no standalone VM entry point.
function Upstream([string]$Command){
    $out=(& ssh @upstreamArgs $Command 2>&1|Out-String).Trim()
    if($LASTEXITCODE){throw "Upstream fixture command failed: $out"}
    $out
}
function Initialize-ImageUpstream {
    $ready=$false
    for($attempt=0;$attempt -lt 90;$attempt++){
        & ssh @upstreamArgs 'true' 2>$null|Out-Null
        if(!$LASTEXITCODE){$ready=$true;break}
        Start-Sleep -Milliseconds 500
    }
    if(!$ready){throw 'Isolated WAN fixture did not boot.'}
    Upstream @'
set -eu
test -x /usr/sbin/uhttpd
uci batch <<'CONFIG'
set network.wan.proto='static'
set network.wan.ipaddr='10.70.1.2'
set network.wan.netmask='255.255.255.0'
set dhcp.wan=dhcp
set dhcp.wan.interface='wan'
set dhcp.wan.ignore='0'
set dhcp.wan.start='100'
set dhcp.wan.limit='20'
set dhcp.wan.leasetime='10m'
add_list dhcp.wan.dhcp_option='3,10.70.1.2'
add_list dhcp.wan.dhcp_option='6,10.70.1.2'
add_list dhcp.@dnsmasq[0].address='/elysium-fixture.example.org/198.18.0.10'
set dhcp.@dnsmasq[0].local='/elysium-fixture.example.org/'
set dhcp.@dnsmasq[0].logqueries='1'
set firewall.@zone[1].input='ACCEPT'
commit
CONFIG
ubus call network reload
/etc/init.d/firewall restart
/etc/init.d/dnsmasq restart
ip addr add 198.18.0.10/32 dev lo
mkdir -p /tmp/elysium-gateway-www/cgi-bin
cat >/tmp/elysium-gateway-www/cgi-bin/echo <<'CGI'
#!/bin/sh
printf 'Content-Type: application/json\r\nCache-Control: no-store\r\n\r\n'
peer_device=$(ip -4 route get "$REMOTE_ADDR" | awk '{for (i=1;i<=NF;i++) if ($i=="dev") print $(i+1)}' | head -n 1)
printf '{"service":"elysium-gateway-fixture","peer":"%s","peerDevice":"%s","nonce":"%s"}\n' "$REMOTE_ADDR" "$peer_device" "$QUERY_STRING"
CGI
chmod 0755 /tmp/elysium-gateway-www/cgi-bin/echo
/usr/sbin/uhttpd -f -p 198.18.0.10:18080 -h /tmp/elysium-gateway-www -x /cgi-bin -t 5 -T 5 >/tmp/elysium-gateway-http.log 2>&1 </dev/null &
echo $! >/tmp/elysium-gateway-http.pid
sleep 1
wget -T 2 -q -O - 'http://198.18.0.10:18080/cgi-bin/echo?fixture-ready'
uci show dhcp.wan
'@
}
function Test-ImageGateway([string]$Stage){
    if($ValidatePppoePreservingUpdate){
        $current=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
        if($current.proto -eq 'pppoe'){return (Test-ImagePppoeConnectivity $Stage)}
    }
    $end=(Get-Date).AddSeconds(45)
    $last=''
    do{
        $wan=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
        if($wan.up -and @($wan.'ipv4-address').Count -and @($wan.route|Where-Object {$_.nexthop -eq '10.70.1.2'}).Count){break}
        $last=$wan|ConvertTo-Json -Depth 8 -Compress
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if(!$wan.up -or !@($wan.route|Where-Object {$_.nexthop -eq '10.70.1.2'}).Count){throw "WAN DHCP did not supply its default route: $last"}
    $wanAddress=$wan.'ipv4-address'[0].address
    if($wanAddress -notmatch '^10\.70\.1\.1[0-9]{2}$' -or '10.70.1.2' -notin $wan.'dns-server'){throw 'WAN DHCP address or DNS differs from the isolated fixture.'}
    $readyTimer=[Diagnostics.Stopwatch]::StartNew()
    $readyAttempts=0
    $transientErrors=[Collections.Generic.List[object]]::new()
    $nonce=[Guid]::NewGuid().ToString('N')
    do{
        $readyAttempts++
        $nonce=[Guid]::NewGuid().ToString('N')
        $probeStage='client-address'
        try{
            $clientState=Client 'ubus call network.interface.wan status'|ConvertFrom-Json
            $clientAddress=$clientState.'ipv4-address'[0].address
            if(!$clientState.up -or !$clientAddress){throw 'Wired client has no active address.'}
            $probeStage='dns'
            $dns=Client 'nslookup -type=A elysium-fixture.example.org 10.0.11.11'
            if($dns -notmatch '198\.18\.0\.10'){throw 'LAN DNS did not resolve the WAN-only fixture name.'}
            $probeStage='http'
            $echoText=Client "wget -T 3 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?$nonce'"
            $probeStage='source-translation'
            $echo=$echoText|ConvertFrom-Json
            if($echo.service -cne 'elysium-gateway-fixture' -or $echo.nonce -cne $nonce -or $echo.peer -cne $wanAddress){throw 'WAN HTTP response did not prove nonce round-trip and WAN source translation.'}
            $probeStage='connection-tracking'
            $connections=Guest 'cat /proc/net/nf_conntrack'
            $flows=@($connections -split "`r?`n"|Where-Object {
                $_ -match "\bsrc=$([regex]::Escape($clientAddress)) dst=198\.18\.0\.10\b" -and
                $_ -match "\bsrc=198\.18\.0\.10 dst=$([regex]::Escape($wanAddress))\b"
            })
            if(!$flows.Count){throw 'Connection tracking did not confirm LAN-to-WAN NAT.'}
            break
        }catch{
            if($transientErrors.Count -lt 8){
                $observation=@{stage=$probeStage;error=$_.Exception.Message}
                if($probeStage -ceq 'connection-tracking'){
                    $observation.clientAddress=$clientAddress
                    $observation.wanAddress=$wanAddress
                    $observation.relatedFlows=@($connections -split "`r?`n"|Where-Object {$_ -match '198\.18\.0\.10'}|Select-Object -First 16)
                }
                $transientErrors.Add($observation)
            }
            if((Get-Date) -ge $end){throw ("Gateway did not become usable at $probeStage within its existing readiness window: "+$_.Exception.Message)}
            Start-Sleep -Milliseconds 250
        }
    }while($true)
    $readyTimer.Stop()
    $firewall=Guest 'nft list chain inet fw4 forward_lan; nft list chain inet fw4 srcnat_wan'
    if($firewall -notmatch 'masquerade'){throw 'WAN masquerade chain is missing.'}
    $lease=Upstream 'cat /tmp/dhcp.leases'
    if($lease -notmatch "52:54:00:71:00:01 $([regex]::Escape($wanAddress))\b"){throw 'WAN address has no corresponding upstream DHCP lease.'}
    $null=Upstream "ip route replace 10.0.11.0/24 via $wanAddress dev eth1"
    $wanIngress=Upstream "if wget -T 2 -q -O /tmp/elysium-wan-ingress 'http://10.0.11.11/healthz' >/dev/null 2>&1; then echo WAN_REACHED_MANAGEMENT; else echo WAN_BLOCKED; fi"
    if($wanIngress -cne 'WAN_BLOCKED'){throw "WAN management ingress check differed: $wanIngress"}
    [ordered]@{stage=$Stage;wan=$wan;clientAddress=$clientAddress;dns=$dns;http=$echo;connectionTracking=$flows;firewall=$firewall;upstreamLease=$lease;wanManagementIngress=$wanIngress;readinessAttempts=$readyAttempts;readinessMilliseconds=$readyTimer.ElapsedMilliseconds;transientErrors=@($transientErrors.ToArray())}
}
function Test-ImageWanReconnect {
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    ManagementLink $false 'wan-adapter'
    $lan=Client 'wget -T 2 -q -O - http://10.0.11.11/healthz'
    if($lan -notmatch '"status":"ok"'){throw 'WAN loss interrupted LAN management.'}
    $outage=Client "if wget -T 2 -q -O /tmp/elysium-outage 'http://198.18.0.10:18080/cgi-bin/echo?outage' >/dev/null 2>&1; then echo UNEXPECTED_SUCCESS; else echo EXPECTED_OUTAGE; fi"
    if($outage -cne 'EXPECTED_OUTAGE'){throw 'Disconnected WAN did not interrupt the external fixture.'}
    $timer=[Diagnostics.Stopwatch]::StartNew()
    ManagementLink $true 'wan-adapter'
    $end=(Get-Date).AddSeconds(60)
    $restored=$false
    $nonce=[Guid]::NewGuid().ToString('N')
    do{
        try{
            $reply=Client "wget -T 2 -q -O - 'http://198.18.0.10:18080/cgi-bin/echo?$nonce'"|ConvertFrom-Json
            if($reply.nonce -ceq $nonce){$restored=$true;break}
        }catch{}
        Start-Sleep -Milliseconds 250
    }while((Get-Date) -lt $end)
    $timer.Stop()
    if(!$restored){throw 'WAN did not reconnect automatically.'}
    $after=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    if($before -cne $after){throw 'Cable reconnection rewrote persistent network settings.'}
    [ordered]@{lanManagementDuringOutage=$true;externalRequestFailedDuringOutage=$true;restoredMilliseconds=$timer.ElapsedMilliseconds;configurationUnchanged=$true;gateway=(Test-ImageGateway 'after-cable-reconnect')}
}
