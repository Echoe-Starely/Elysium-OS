# Native PPPoE measurement through the authenticated product API, isolated peer only.
function Copy-ImageFixture([int]$Port,[string]$Source,[string]$Destination){
    & scp -O @connection -P $Port -r $Source "root@127.0.0.1:$Destination" 2>&1|Out-Null
    if($LASTEXITCODE){throw 'Could not transfer the verified PPPoE fixture.'}
}
function Initialize-ImagePppoePeer {
    $peer=Join-Path $project '.tmp/pppoe-peer-dependencies/current-official-locked'
    $context=Get-Content -LiteralPath "$peer/context.json" -Raw|ConvertFrom-Json
    if($context.status -cne 'PASS' -or !$context.officialIndexSignatureVerifiedByAnchoredFetch -or !$context.emptyKeyringRejected){throw 'Signed peer dependency snapshot is required.'}
    foreach($entry in $context.files.PSObject.Properties){if((Digest (Join-Path $peer $entry.Name)) -cne $entry.Value){throw 'Peer dependency input changed.'}}
    $observerRoot=Join-Path $project '.tmp/pppoe-phase-observer-build-v3'
    $observer=Get-Content -LiteralPath "$observerRoot/context.json" -Raw|ConvertFrom-Json
    if($observer.status -cne 'PASS' -or (Digest "$observerRoot/pppoe-phase-observer") -cne $observer.binarySha256){throw 'Verified bounded PPP phase observer is required.'}
    Copy-ImageFixture $upstreamPort "$peer/repository" '/tmp/elysium-pppoe-peer'
    Copy-ImageFixture $sshPort "$observerRoot/pppoe-phase-observer" '/tmp/elysium-ppp-observer'
    Copy-ImageFixture $upstreamPort "$observerRoot/pppoe-phase-observer" '/tmp/elysium-ppp-observer'
    $null=Upstream 'chmod 0700 /tmp/elysium-ppp-observer'
    Copy-ImageFixture $clientPort "$observerRoot/pppoe-phase-observer" '/tmp/elysium-ppp-observer'
    $null=Client 'chmod 0700 /tmp/elysium-ppp-observer'
    $native=Join-Path $project 'target/x86_64-unknown-linux-musl/release/examples/pppoe-api-probe'
    Copy-ImageFixture $clientPort $native '/tmp/elysium-pppoe-api-probe'
    $null=Client 'chmod 0700 /tmp/elysium-pppoe-api-probe'
    $selftest=Guest 'chmod 0700 /tmp/elysium-ppp-observer; /tmp/elysium-ppp-observer selftest'
    if(!($selftest|ConvertFrom-Json).selftest.Equals('PASS')){throw 'Protocol observer self-test failed.'}
    $providerBefore=Upstream 'sha256sum /usr/sbin/pppd /usr/lib/pppd/2.5.2/pppoe.so'
    $installed=Upstream @'
set -eu
apk add --no-network --repositories-file /dev/null --repository file:///tmp/elysium-pppoe-peer/packages.adb rp-pppoe-common=4.0-r2 rp-pppoe-server=4.0-r2
umask 077
cat >/tmp/elysium-pppoe-options <<'OPTIONS'
require-pap
auth
name elysium-peer
nodefaultroute
noipdefault
ms-dns 10.70.1.2
nolog
OPTIONS
cat >/etc/ppp/pap-secrets <<'SECRETS'
"elysium-fixture" "elysium-peer" "fixture-only-secret" *
SECRETS
chmod 0600 /etc/ppp/pap-secrets /tmp/elysium-pppoe-options
/usr/sbin/pppoe-server -I eth1 -k -C elysium-fixture -L 10.70.1.2 -R 10.70.1.100 -N 1 -x 1 -O /tmp/elysium-pppoe-options -X /tmp/elysium-pppoe-server.pid
test -s /tmp/elysium-pppoe-server.pid
nft insert rule inet fw4 input iifname ppp0 ip saddr 10.70.1.100 ip daddr 10.70.1.2 udp dport 53 accept
nft insert rule inet fw4 input iifname ppp0 ip saddr 10.70.1.100 ip daddr 198.18.0.10 tcp dport 18080 accept
'@
    if($providerBefore -cne (Upstream 'sha256sum /usr/sbin/pppd /usr/lib/pppd/2.5.2/pppoe.so')){throw 'Peer PPP provider was unexpectedly replaced.'}
    @{dependencyContextSha256=(Digest "$peer/context.json");observerBinarySha256=$observer.binarySha256;clientProbeSha256=(Digest $native);observerSelftest=($selftest|ConvertFrom-Json);providerUnchanged=$true;installed=$installed}
}
function Start-ImagePppoeObserver {
    $arguments=$upstreamArgs+@('/tmp/elysium-ppp-observer capture eth1 300')
    $quoted=$arguments|ForEach-Object {if($_ -match '\s'){'"'+$_+'"'}else{$_}}
    Start-Process -FilePath (Get-Command ssh).Source -ArgumentList ($quoted -join ' ') -RedirectStandardOutput "$case/pppoe-phases.jsonl" -RedirectStandardError "$case/pppoe-observer-error.log" -WindowStyle Hidden -PassThru
}
function Start-PppoeForwardingObserver {
    $source=Join-Path $PSScriptRoot 'fixtures/Observe-PppoeForwarding.sh'
    $frozen=Join-Path $case 'inputs/Observe-PppoeForwarding.sh'
    [IO.File]::WriteAllText($frozen,[IO.File]::ReadAllText($source).Replace("`r`n","`n"),[Text.UTF8Encoding]::new($false))
    Copy-ImageFixture $sshPort $frozen '/tmp/observe-elysium-pppoe-forwarding.sh'
    $arguments=$sshArgs+@('sh /tmp/observe-elysium-pppoe-forwarding.sh')
    $quoted=$arguments|ForEach-Object {if($_ -match '\s'){'"'+$_+'"'}else{$_}}
    Start-Process -FilePath (Get-Command ssh).Source -ArgumentList ($quoted -join ' ') -RedirectStandardOutput "$case/pppoe-forwarding.log" -RedirectStandardError "$case/pppoe-forwarding.error" -WindowStyle Hidden -PassThru
}
function Add-FixturePppoeWanZoneDevice {
    # This is a QEMU-only candidate. Keep the original firewall policy and
    # associate the exact single-WAN PPPoE name with its existing WAN zone.
    Guest @'
set -eu
zone=$(uci -q show firewall | sed -n "s/^firewall\.\(.*\)\.name='wan'$/\1/p")
test -n "$zone" && test "$(printf '%s\n' "$zone" | wc -l)" = 1 || { echo 'Expected one WAN zone'; exit 40; }
input=$(uci -q get "firewall.$zone.input")
forward=$(uci -q get "firewall.$zone.forward")
case "$input" in REJECT|DROP) ;; *) echo 'WAN input is not restricted'; exit 41;; esac
case "$forward" in REJECT|DROP) ;; *) echo 'WAN forwarding is not restricted'; exit 42;; esac
test "$(uci -q get "firewall.$zone.masq")" = 1 || { echo 'Missing WAN NAT policy'; exit 43; }
test -z "$(uci -q changes firewall)" || { echo 'Uncommitted firewall changes'; exit 44; }
uci -q add_list "firewall.$zone.device=pppoe-wan"
fw4 check
uci -q commit firewall
/etc/init.d/firewall reload
nft list chain inet fw4 accept_to_wan | grep 'oifname.*"pppoe-wan".*accept'
echo PPPoE_WAN_ZONE_CANDIDATE_READY
'@
}
function Get-PppoeWanZoneState {
    $configHash=Guest 'sha256sum /etc/config/firewall'
    $configured=Guest @'
zone=$(uci -q show firewall | sed -n "s/^firewall\.\(.*\)\.name='wan'$/\1/p")
uci -q get "firewall.$zone.device" || true
'@
    $forwarding=Guest 'nft list chain inet fw4 accept_to_wan'
    $dispatch=Guest 'nft list chain inet fw4 srcnat'
    $nat=Guest 'nft list chain inet fw4 srcnat_wan'
    [ordered]@{
        firewallSha256=($configHash -split '\s+')[0]
        deviceConfigured=('pppoe-wan' -in ($configured -split '\s+'))
        deviceAccepted=($forwarding -match 'oifname.*"pppoe-wan".*accept')
        deviceMasqueraded=($dispatch -match 'oifname.*"pppoe-wan".*jump srcnat_wan' -and $nat -match '\bmasquerade\b')
    }
}
function Complete-ImageWanChange([string]$TransactionId) {
    $end=(Get-Date).AddSeconds(80)
    do{
        $change=WanRequest '/api/v1/network/change'
        if($change.body.change.state -eq 'stabilizing' -and $change.body.change.secondsRemaining -eq 0){$change=WanRequest "/api/v1/network/change/$TransactionId/complete" 'POST' @{}}
        if($change.body.change.state -eq 'saved'){return $change.body.change}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    throw 'PPPoE configuration was not confirmed after the safe undo window.'
}
function Initialize-LegacyPppoeConfiguration {
    $fixture=Initialize-ImagePppoePeer
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200){throw 'Legacy PPPoE setup login failed.'}
    $wanCsrf=$login.body.csrfToken
    $inventory=WanRequest '/api/v1/network/ports'
    $wan=@($inventory.body.ports|Where-Object currentRole -eq 'WAN')
    if($wan.Count -ne 1){throw 'Legacy PPPoE setup requires one selected WAN.'}
    $configured=Invoke-ImagePppoeRequest 'configure' $wan[0].hardwareId
    $saved=Complete-ImageWanChange $configured.transactionId
    $connectivity=Test-ImagePppoeConnectivity 'legacy-pppoe-before-upgrade'
    $zone=Get-PppoeWanZoneState
    if($zone.deviceConfigured){throw 'The baseline must retain its original WAN device policy.'}
    $network=Guest 'sha256sum /etc/config/network'
    $firewall=Guest 'uci -q show firewall'
    @{status='PASS';scope='source PPPoE connectivity and saved account before update; source timing is not the candidate latency gate';fixture=$fixture;configured=$configured;saved=$saved;connectivity=$connectivity;zone=$zone;networkSha256=$network;firewall=$firewall}
}
function Test-PppoeWanAssociationPolicy([string]$Before,[string]$After) {
    $added=@($After -split "`r?`n"|Where-Object {$_ -match "^firewall\..+\.device='pppoe-wan'$"})
    $remaining=@($After -split "`r?`n"|Where-Object {$_ -cnotin $added}) -join "`n"
    if($added.Count -ne 1 -or $remaining -cne ($Before -replace "`r`n","`n")){throw 'Legacy WAN association changed additional firewall settings.'}
    $true
}
function Test-PppoeWanAssociationUndo([string]$Hardware) {
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    $firewallBefore=Guest 'uci -q show firewall'
    $zoneBefore=Get-PppoeWanZoneState
    if($zoneBefore.deviceAccepted){throw 'This upgraded fixture must begin with the original unoptimized WAN configuration.'}
    $profile=@{stableHardwareId=$Hardware;connection=@{type='pppoe';username='elysium-fixture';password='fixture-only-secret'}}
    $applied=WanRequest '/api/v1/network/change/connection' 'POST' @{profile=$profile}
    if($applied.status -ne 200){throw 'Legacy single-WAN association was not admitted.'}
    $zoneApplied=Get-PppoeWanZoneState
    if(!$zoneApplied.deviceAccepted -or !$zoneApplied.deviceMasqueraded){throw 'Legacy WAN association did not produce the precise forwarding and NAT rules.'}
    $firewallApplied=Guest 'uci -q show firewall'
    $null=Test-PppoeWanAssociationPolicy $firewallBefore $firewallApplied
    $undo=WanRequest "/api/v1/network/change/$($applied.body.change.transactionId)/undo" 'POST' @{}
    if($undo.status -ne 200){throw 'Legacy WAN association could not be undone.'}
    $gateway=Test-ImageGateway 'after-legacy-wan-association-undo'
    $after=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    $zoneAfter=Get-PppoeWanZoneState
    if($before -cne $after -or $zoneAfter.deviceAccepted){throw 'Undo did not restore the original network and firewall bytes.'}
    @{status='PASS';before=$before;after=$after;firewallPolicyPreserved=$true;firewallBefore=$firewallBefore;firewallApplied=$firewallApplied;zoneBefore=$zoneBefore;zoneApplied=$zoneApplied;zoneAfter=$zoneAfter;gateway=$gateway}
}
function Test-ImageUpgradedPppoe {
    $facts.phase='pppoe-after-signed-update'
    $proof=[ordered]@{status='RUNNING';bootBefore=(Guest 'cat /proc/sys/kernel/random/boot_id')}
    $facts.upgradedPppoe=$proof
    if($ValidatePppoePreservingUpdate){
        $proof.networkBeforeReconnect=Guest 'sha256sum /etc/config/network'
        if($proof.networkBeforeReconnect -cne $facts.legacyPppoe.networkSha256){throw 'Upgrade changed the saved PPPoE account configuration.'}
        $proof.zoneBeforeReconnect=Get-PppoeWanZoneState
        if($proof.zoneBeforeReconnect.deviceConfigured){throw 'Legacy PPPoE policy changed before the direct reconnect.'}
        $proof.credentialsReentered=$false
    }
    $facts.pppoe=Test-ImagePppoe
    if($ValidatePppoePreservingUpdate){
        $proof.networkAfterReconnect=Guest 'sha256sum /etc/config/network'
        if($proof.networkBeforeReconnect -cne $proof.networkAfterReconnect){throw 'Direct reconnect changed the PPPoE account configuration.'}
        $proof.zoneAfterReconnect=Get-PppoeWanZoneState
        if(!$proof.zoneAfterReconnect.deviceConfigured){throw 'Direct reconnect did not persist the exact PPPoE WAN association.'}
        $proof.firewallAfterReconnect=Guest 'uci -q show firewall'
        $proof.firewallPolicyPreserved=Test-PppoeWanAssociationPolicy $facts.legacyPppoe.firewall $proof.firewallAfterReconnect
    }
    if($ValidatePppoeFaults){$facts.pppoeFaults=Test-ImagePppoeFaults}
    $proof.beforeRestart=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/firewall /etc/config/dhcp /etc/elysium/network-role-state.d/role-plan-*.json'
    & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
    ManagementLink $false
    try{$proof.wiredAfterRestart=WiredHealth $true}finally{ManagementLink $true}
    $proof.bootAfter=Boot $proof.bootBefore
    $proof.gatewayAfter=Test-ImagePppoeConnectivity 'upgraded-pppoe-after-reboot'
    $proof.afterRestart=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/firewall /etc/config/dhcp /etc/elysium/network-role-state.d/role-plan-*.json'
    $proof.zoneAfterRestart=Get-PppoeWanZoneState
    if($proof.beforeRestart -cne $proof.afterRestart -or !$proof.zoneAfterRestart.deviceAccepted -or !$proof.zoneAfterRestart.deviceMasqueraded){throw 'Upgraded PPPoE configuration or firewall rules did not survive reboot.'}
    $proof.status='PASS'
}
function Invoke-ImagePppoeRequest([string]$Kind,[string]$Hardware){
    $payload=@{kind=$Kind;stableHardwareId=$Hardware;cookie=$wanSession.Cookies.GetCookieHeader([Uri]"http://127.0.0.1:$httpPort");csrf=$wanCsrf;nonce=[Guid]::NewGuid().ToString('N')}|ConvertTo-Json -Compress
    $output=($payload|& ssh @clientArgs '/tmp/elysium-pppoe-api-probe' 2>&1|Out-String).Trim()
    if($LASTEXITCODE){throw "Native PPPoE client probe failed: $output"}
    $output|ConvertFrom-Json
}
function Get-ImagePppoeProbeCommand([string]$Nonce,[int]$Seconds=25){
    if($Nonce -notmatch '^[a-f0-9]{32}$'){throw 'Expected a fixed probe nonce.'}
    $command=@'
end=$(($( /tmp/elysium-ppp-observer now )+__LIMIT__))
while [ "$(/tmp/elysium-ppp-observer now)" -lt "$end" ]; do
    body=$(wget -T 1 -q -O - 'http://198.18.0.10:18080/cgi-bin/echo?__NONCE__' 2>/dev/null) || body=''
    if [ -n "$body" ] && [ "$(printf '%s' "$body" | jsonfilter -e @.nonce)" = '__NONCE__' ] && [ "$(printf '%s' "$body" | jsonfilter -e @.peerDevice)" = ppp0 ]; then
        ipv4_ns=$(/tmp/elysium-ppp-observer now)
        resolved=$(wget -T 2 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?__NONCE__' 2>/dev/null) || exit 72
        dns_ns=$(/tmp/elysium-ppp-observer now)
        printf '{"http":%s,"ipv4ToDnsProbeMilliseconds":%s}\n' "$resolved" "$(((dns_ns-ipv4_ns)/1000000))"
        exit 0
    fi
    /tmp/elysium-ppp-observer pause 25
done
exit 71
'@
    $command.Replace('__NONCE__',$Nonce).Replace('__LIMIT__',[string]($Seconds*1000000000L))
}
function Wait-ImagePppoe([string]$Nonce){
    $observed=Client (Get-ImagePppoeProbeCommand $Nonce)|ConvertFrom-Json
    if($observed.http.nonce -cne $Nonce -or $observed.http.peer -cne '10.70.1.100' -or $observed.http.peerDevice -cne 'ppp0'){throw 'PPPoE probe did not prove its target, interface and translated address.'}
    @{http=$observed.http;ipv4ToDnsProbeMilliseconds=$observed.ipv4ToDnsProbeMilliseconds}
}

function Test-ImageBrowserPppoe {
    $proof=[ordered]@{status='RUNNING';scope='host time before browser click call to host receipt of wired client PPP/DNS/HTTP proof';targetMilliseconds=4000}
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200){throw 'Browser PPPoE fixture login failed.'}
    $wanCsrf=$login.body.csrfToken
    $ports=(WanRequest '/api/v1/network/ports').body.ports
    $wan=@($ports|Where-Object currentRole -ceq 'WAN')
    $lan=@($ports|Where-Object currentRole -ceq 'LAN')
    if($wan.Count -ne 1 -or !$lan.Count){throw 'Expected one active WAN and a LAN.'}
    $roles=@($ports|ForEach-Object{@{stableHardwareId=$_.hardwareId;role=$_.currentRole}})
    $before=Guest 'sha256sum /etc/config/network'
    $wrong=WanRequest '/api/v1/network/change' 'POST' @{roles=$roles;profile=@{stableHardwareId=$lan[0].hardwareId;connection=@{type='dhcp'}}}
    if($wrong.status -ne 400 -or (Guest 'sha256sum /etc/config/network') -cne $before){throw 'Combined connection request accepted a different port.'}
    # Keep the host management link on eth1 while moving the wired test link to WAN.
    $replacement=@($lan|Where-Object kernelName -ceq 'eth2')
    if($replacement.Count -ne 1){throw 'The separate wired fixture port is missing.'}
    $changedRoles=@($ports|ForEach-Object{
        $role=if($_.hardwareId -ceq $replacement[0].hardwareId){'WAN'}elseif($_.hardwareId -ceq $wan[0].hardwareId){'UNASSIGNED'}else{$_.currentRole}
        @{stableHardwareId=$_.hardwareId;role=$role}
    })
    $profile=@{stableHardwareId=$replacement[0].hardwareId;connection=@{type='staticIpv4';address='10.70.1.200';netmask='255.255.255.0';gateway='10.70.1.2';dnsServers=@('10.70.1.2')}}
    $applied=WanRequest '/api/v1/network/change' 'POST' @{roles=$changedRoles;profile=$profile}
    if($applied.status -ne 200){throw 'Combined role and connection configuration did not apply.'}
    $combined=Guest 'uci -q get network.wan.device; uci -q get network.wan.proto; uci -q get network.wan.ipaddr'
    if($combined -notmatch '(?s)^eth2\s+static\s+10\.70\.1\.200$'){throw 'The combined change did not write its intended role and profile.'}
    $undo=WanRequest "/api/v1/network/change/$($applied.body.change.transactionId)/undo" 'POST' @{}
    if($undo.status -ne 200 -or (Guest 'sha256sum /etc/config/network') -cne $before){throw 'Combined change undo did not restore the original configuration bytes.'}
    $proof.combinedProfile=@{mismatchedPortStatus=$wrong.status;applyStatus=$applied.status;wanDevice='eth2';undoStatus=$undo.status;originalBytesRestored=$true;wiredHealthRestored=(WiredHealth)}
    $proof.fixture=Initialize-ImagePppoePeer
    $nonce=[Guid]::NewGuid().ToString('N')
    $start=Join-Path $case 'browser-pppoe-start'
    $stdout=Join-Path $case 'browser-pppoe-probe.log'
    $commandFile=Join-Path $case 'browser-pppoe-probe.sh'
    [IO.File]::WriteAllText($commandFile,(Get-ImagePppoeProbeCommand $nonce 180).Replace("`r`n","`n"),[Text.UTF8Encoding]::new($false))
    Copy-ImageFixture $clientPort $commandFile '/tmp/elysium-browser-pppoe-probe.sh'
    $observer=$null;$probe=$null
    try{
        $observer=Start-ImagePppoeObserver
        $end=(Get-Date).AddSeconds(5)
        do{
            $observerReady=(Get-Content -LiteralPath "$case/pppoe-phases.jsonl" -Raw -ErrorAction SilentlyContinue) -match 'observerReady'
            if(!$observerReady){Start-Sleep -Milliseconds 50}
        }while(!$observerReady -and (Get-Date) -lt $end)
        if(!$observerReady){throw 'The protocol observer did not become ready before the browser sample.'}
        $arguments=$clientArgs+@('sh /tmp/elysium-browser-pppoe-probe.sh')
        $quoted=$arguments|ForEach-Object {if($_ -match '\s'){'"'+$_+'"'}else{$_}}
        $probe=Start-Process -FilePath (Get-Command ssh).Source -ArgumentList ($quoted -join ' ') -RedirectStandardOutput $stdout -RedirectStandardError "$case/browser-pppoe-probe-error.log" -WindowStyle Hidden -PassThru
        @{case=$case;url="http://127.0.0.1:$httpPort";deadlineSeconds=180;wanHardwareId=$wan[0].hardwareId}|ConvertTo-Json|Set-Content -LiteralPath "$case/browser-pppoe-ready.json" -Encoding utf8NoBOM
        Write-Host ('Browser PPPoE ready: '+$case)
        $end=(Get-Date).AddSeconds(180)
        while((Get-Date) -lt $end -and !$probe.HasExited){Start-Sleep -Milliseconds 25}
        $proof.receivedEpochMilliseconds=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
        if(!$probe.HasExited -or $probe.ExitCode -ne 0){throw 'Wired browser PPPoE probe did not complete.'}
        $proof.wired=Get-Content -LiteralPath $stdout -Raw|ConvertFrom-Json
        if($proof.wired.http.nonce -cne $nonce -or $proof.wired.http.peerDevice -cne 'ppp0' -or $proof.wired.http.peer -cne '10.70.1.100'){throw 'Wired browser probe did not use the PPP interface.'}
        $end=(Get-Date).AddSeconds(30)
        while(!(Test-Path -LiteralPath $start) -and (Get-Date) -lt $end){Start-Sleep -Milliseconds 100}
        $proof.clickEpochMilliseconds=[long](Get-Content -LiteralPath $start -Raw)
        $proof.upperBoundMilliseconds=$proof.receivedEpochMilliseconds-$proof.clickEpochMilliseconds
        if($proof.upperBoundMilliseconds -lt 0){throw 'Browser click time follows the independent connectivity proof.'}
        $end=(Get-Date).AddSeconds(80)
        do{
            $response=(WanRequest '/api/v1/network/change').body
            if($response.change.state -ceq 'stabilizing' -and $response.change.secondsRemaining -eq 0){
                $response=(WanRequest "/api/v1/network/change/$($response.change.transactionId)/complete" 'POST' @{}).body
            }
            if($response.change.state -ceq 'saved'){break}
            Start-Sleep -Milliseconds 250
        }while((Get-Date) -lt $end)
        if($response.change.state -cne 'saved'){throw 'Browser-initiated PPPoE configuration did not become durable.'}
        $proof.transaction=$response.change
        if($proof.transaction.transactionId -notmatch '^web-connection-'){throw 'Browser did not submit through the single WAN connection endpoint.'}
        $proof.connectivity=Test-ImagePppoeConnectivity 'after-browser-apply'
        if($proof.upperBoundMilliseconds -gt $proof.targetMilliseconds){throw 'Browser click to wired connectivity exceeded the four second target.'}
        $proof.status='PASS'
    }catch{$proof.status='FAILED';$proof.error=$_.Exception.Message;throw}finally{
        foreach($process in @($observer,$probe)){if($process -and !$process.HasExited){$process.Kill();$process.WaitForExit()}}
        $proof.protocolEvents=@(Get-Content -LiteralPath "$case/pppoe-phases.jsonl" -ErrorAction SilentlyContinue|ForEach-Object{$_|ConvertFrom-Json})
        if($proof.status -ceq 'PASS'){
            $events=@($proof.protocolEvents|Where-Object direction -ceq 'tx')
            if(@($events|Where-Object event -ceq 'PADS').Count -ne 1 -or
                !@($events|Where-Object {$_.event -ceq 'PAP' -and $_.code -eq 2}).Count -or
                !@($events|Where-Object {$_.event -ceq 'IPCP' -and $_.code -eq 2}).Count){
                $proof.status='FAILED';$proof.error='Protocol trace did not confirm the browser-initiated PPPoE session.'
            }
        }
        $proof|ConvertTo-Json -Depth 16|Set-Content -LiteralPath "$case/browser-pppoe-result.json" -Encoding utf8NoBOM
    }
    if($proof.status -cne 'PASS'){throw $proof.error}
    $proof
}
function Test-ImagePppoeConnectivity([string]$Stage){
    $nonce=[Guid]::NewGuid().ToString('N')
    $reachable=Wait-ImagePppoe $nonce
    $state=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
    if(!$state.up -or $state.proto -cne 'pppoe'){throw 'HTTP fixture was not reached over the active PPPoE interface.'}
    $route=Guest 'ip -4 route get 198.18.0.10'
    if($route -notmatch 'pppoe-wan'){throw 'External target did not use the PPP interface.'}
    $clientState=Client 'ubus call network.interface.wan status'|ConvertFrom-Json
    $address=[regex]::Escape($clientState.'ipv4-address'[0].address)
    $connections=Guest 'cat /proc/net/nf_conntrack'
    $flows=@($connections -split "`r?`n"|Where-Object {$_ -match "src=$address dst=198\.18\.0\.10\b" -and $_ -match 'src=198\.18\.0\.10 dst=10\.70\.1\.100\b'})
    if(!$flows.Count){throw 'PPPoE client traffic did not produce the expected translated connection.'}
    $null=Upstream 'ip route replace 10.0.11.0/24 dev ppp0'
    $blocked=Upstream 'if wget -T 2 -q -O /tmp/elysium-pppoe-ingress http://10.0.11.11/healthz >/dev/null 2>&1; then echo UNEXPECTED_SUCCESS; else echo BLOCKED; fi'
    if($blocked -cne 'BLOCKED'){throw 'PPPoE WAN unexpectedly reached LAN management.'}
    @{stage=$Stage;wan=$state;http=$reachable.http;route=$route;connectionTracking=$flows;wanManagementBlocked=$true}
}
function Test-ImagePppoe {
    $fixture=if($ValidatePppoePreservingUpdate){$facts.legacyPppoe.fixture}else{Initialize-ImagePppoePeer}
    if($ValidatePppoePreservingUpdate){
        $observer=Join-Path $project '.tmp/pppoe-phase-observer-build-v3/pppoe-phase-observer'
        if((Digest $observer) -cne $fixture.observerBinarySha256){throw 'The verified PPP observer changed during the upgrade.'}
        Copy-ImageFixture $sshPort $observer '/tmp/elysium-ppp-observer'
        $facts.upgradedPppoe.observerReload=Guest 'chmod 0700 /tmp/elysium-ppp-observer; /tmp/elysium-ppp-observer selftest'|ConvertFrom-Json
        if($facts.upgradedPppoe.observerReload.selftest -cne 'PASS'){throw 'The reloaded PPP observer did not pass its self-test.'}
    }
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200){throw 'PPPoE test login failed.'}
    $wanCsrf=$login.body.csrfToken
    $inventory=WanRequest '/api/v1/network/ports'
    $wan=@($inventory.body.ports|Where-Object currentRole -eq 'WAN')
    if($wan.Count -ne 1){throw 'PPPoE requires one selected WAN.'}
    if($ValidatePppoeAfterUpdate -and !$ValidatePppoePreservingUpdate){$facts.upgradedPppoe.associationUndo=Test-PppoeWanAssociationUndo $wan[0].hardwareId}
    $samples=[Collections.Generic.List[object]]::new()
    $measurement=[ordered]@{status='RUNNING';scope='client-native monotonic API request through usable IPv4/DNS/NAT; SSH setup excluded, browser click and real device not measured';targetMilliseconds=4000;fixture=$fixture;samples=@();protocolEvents=@()}
    $observerProcess=$null
    $forwardingProcess=$null
    try{
        if($ProbeStaticPppoeWanZone){
            $measurement.wanZoneExperiment=Add-FixturePppoeWanZoneDevice
        }
        $observerProcess=Start-ImagePppoeObserver
        $end=(Get-Date).AddSeconds(5)
        do{
            if((Get-Content -LiteralPath "$case/pppoe-phases.jsonl" -Raw -ErrorAction SilentlyContinue) -match 'observerReady'){break}
            Start-Sleep -Milliseconds 50
        }while((Get-Date) -lt $end)
        if((Get-Content -LiteralPath "$case/pppoe-phases.jsonl" -Raw) -notmatch 'observerReady'){throw 'The live bounded protocol observer did not become ready.'}
        if($ObservePppoeForwarding){
            $measurement.wanZoneBeforeDial=Get-PppoeWanZoneState
            $forwardingProcess=Start-PppoeForwardingObserver
            $end=(Get-Date).AddSeconds(5)
            do{
                $forwardingReady=(Get-Content -LiteralPath "$case/pppoe-forwarding.log" -Raw -ErrorAction SilentlyContinue) -match 'READY'
                if(!$forwardingReady){Start-Sleep -Milliseconds 50}
            }while(!$forwardingReady -and !$forwardingProcess.HasExited -and (Get-Date) -lt $end)
            if(!$forwardingReady -or $forwardingProcess.HasExited){throw 'The isolated forwarding observer did not become ready.'}
            $measurement.forwardingObserverSha256=Digest (Join-Path $case 'inputs/Observe-PppoeForwarding.sh')
        }
        $initialOperation=if($ValidatePppoePreservingUpdate){'reconnect'}else{'configure'}
        $measurement.initialOperation=$initialOperation
        $apply=Invoke-ImagePppoeRequest $initialOperation $wan[0].hardwareId
        $samples.Add($apply)
        if($ObservePppoeForwarding){
            if($ValidatePppoePreservingUpdate){$measurement.wanZoneAfterReconnect=Get-PppoeWanZoneState}else{$measurement.wanZoneAfterConfigure=Get-PppoeWanZoneState}
        }
        if(!$ValidatePppoePreservingUpdate){$null=Complete-ImageWanChange $apply.transactionId}
        for($sample=0;$sample -lt $PppoeSamples;$sample++){
            $samples.Add((Invoke-ImagePppoeRequest 'reconnect' $wan[0].hardwareId))
            $measurement.samples=@($samples.ToArray())
            $measurement|ConvertTo-Json -Depth 14|Set-Content -LiteralPath "$case/pppoe-measurements.json" -Encoding utf8NoBOM
        }
        $measurement.connectivity=Test-ImagePppoeConnectivity 'before-reboot'
        $times=@($samples|ForEach-Object {[double]$_.usableMilliseconds}|Sort-Object)
        $measurement.sampleCount=$times.Count
        $measurement.maximumMilliseconds=$times[-1]
        $measurement.medianMilliseconds=$times[[int][Math]::Floor($times.Count/2)]
        $measurement.p95Milliseconds=$times[[int][Math]::Ceiling($times.Count*0.95)-1]
        $measurement.timeTargetPassed=($times[-1] -le 4000)
        $measurement.status=if($measurement.timeTargetPassed){'PASS'}else{'FAILED'}
    }catch{$measurement.status='FAILED';$measurement.error=($_|Out-String).Trim();throw}finally{
        if($forwardingProcess){
            if(!$forwardingProcess.HasExited){$forwardingProcess.Kill();$forwardingProcess.WaitForExit()}
            try{
                $measurement.rtnetlink=Guest 'tail -n 256 /tmp/elysium-pppoe-forwarding/rtnetlink.log; cat /tmp/elysium-pppoe-forwarding/rtnetlink.error'
            }catch{}
            $measurement.forwardingTransitions=@(Get-Content -LiteralPath "$case/pppoe-forwarding.log" -ErrorAction SilentlyContinue|Where-Object {$_ -match '^\d+ route=[01] zone=[01]$'})
        }
        try{
            if($observerProcess -and !$observerProcess.HasExited){$observerProcess.Kill();$observerProcess.WaitForExit()}
            $events=Get-Content -LiteralPath "$case/pppoe-phases.jsonl" -Raw
            $measurement.protocolEvents=@($events -split "`r?`n"|Where-Object {$_}|ForEach-Object {$_|ConvertFrom-Json})
        }catch{}
        $measurement.samples=@($samples.ToArray())
        $measurement|ConvertTo-Json -Depth 14|Set-Content -LiteralPath "$case/pppoe-measurements.json" -Encoding utf8NoBOM
    }
    $measurement.confirmedSessions=@($measurement.protocolEvents|Where-Object {$_.event -eq 'PADS' -and $_.direction -eq 'tx'}).Count
    $measurement.confirmedPap=@($measurement.protocolEvents|Where-Object {$_.event -eq 'PAP' -and $_.direction -eq 'tx' -and $_.code -eq 2}).Count
    $measurement.confirmedIpv4=@($measurement.protocolEvents|Where-Object {$_.event -eq 'IPCP' -and $_.direction -eq 'tx' -and $_.code -eq 2}).Count
    if($measurement.confirmedSessions -ne $samples.Count -or $measurement.confirmedPap -lt $samples.Count -or $measurement.confirmedIpv4 -lt $samples.Count){
        $measurement.status='FAILED';$measurement.error='Protocol events did not confirm every new PPPoE session, PAP success and IPv4 negotiation.'
    }
    $measurement|ConvertTo-Json -Depth 14|Set-Content -LiteralPath "$case/pppoe-measurements.json" -Encoding utf8NoBOM
    if($measurement.error){throw $measurement.error}
    $measurement
}
