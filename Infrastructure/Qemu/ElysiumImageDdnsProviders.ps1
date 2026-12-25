# Exercise the packaged Cloudflare client against an isolated HTTPS publisher.
function Initialize-DdnsProviderPublisher {
    $directory=Join-Path $case 'ddns-tls'
    $null=[IO.Directory]::CreateDirectory($directory)
    $linuxDirectory=(& wsl -d Ubuntu-24.04 --exec wslpath -a -u $directory|Out-String).Trim()
    if($LASTEXITCODE){throw 'Could not resolve the isolated DDNS TLS directory.'}
    & wsl -d Ubuntu-24.04 --exec openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=api.cloudflare.com -addext subjectAltName=DNS:api.cloudflare.com -keyout "$linuxDirectory/server.key" -out "$linuxDirectory/server.crt" 2>&1|Out-Null
    if($LASTEXITCODE){throw 'Could not create the isolated DDNS TLS identity.'}
    $certificate=Join-Path $directory 'server.crt'
    $key=Join-Path $directory 'server.key'
    try{
        & scp @connection -O -P $upstreamPort $certificate $key 'root@127.0.0.1:/tmp/'
        if($LASTEXITCODE){throw 'Could not copy the isolated publisher credentials.'}
    }finally{Remove-Item -LiteralPath $key}
    & scp @connection -O -P $sshPort $certificate 'root@127.0.0.1:/tmp/ddns-fixture-ca.pem'
    if($LASTEXITCODE){throw 'Could not copy the isolated DDNS trust input.'}
    $null=Upstream @'
set -eu
root=/tmp/elysium-ddns-www
mkdir -p "$root/client"
cat >"$root/client/v4" <<'CGI'
#!/bin/sh
set -eu
zone=11111111111111111111111111111111
record=22222222222222222222222222222222
if [ "${HTTP_AUTHORIZATION:-}" != 'Bearer fixture-token' ]; then
    printf 'Status: 401 Unauthorized\r\nContent-Type: application/json\r\n\r\n{"success":false}\n'
    exit 0
fi
printf 'Content-Type: application/json\r\nCache-Control: no-store\r\n\r\n'
ip=$(cat /tmp/elysium-ddns-address 2>/dev/null || echo 198.18.0.20)
case "$REQUEST_METHOD ${PATH_INFO:-}?${QUERY_STRING:-}" in
    'GET /zones?name=elysium-fixture.example.org')
        echo ZONE >> /tmp/elysium-ddns-publisher.proof
        printf '{"success":true,"result":[{"id":"%s"}]}\n' "$zone"
        ;;
    "GET /zones/$zone/dns_records?name=router.elysium-fixture.example.org&type=A")
        echo RECORD >> /tmp/elysium-ddns-publisher.proof
        printf '{"success":true,"result":[{"id":"%s","content":"%s"}]}\n' "$record" "$ip"
        ;;
    "GET /zones/$zone/dns_records/$record?")
        printf '{"success":true,"result":{"content":"%s"}}\n' "$ip"
        ;;
    "PATCH /zones/$zone/dns_records/$record?")
        content=$(jsonfilter -e '@.content')
        case "$content" in
            10.70.1.10[0-9]|10.70.1.11[0-9]) ;;
            *) printf '{"success":false}\n'; exit 0;;
        esac
        printf '%s\n' "$content" > /tmp/elysium-ddns-address
        printf 'UPDATED %s\n' "$content" >> /tmp/elysium-ddns-publisher.proof
        printf '{"success":true,"result":{"content":"%s"}}\n' "$content"
        ;;
    *) printf '{"success":false}\n';;
esac
CGI
chmod 0755 "$root/client/v4"
chmod 0600 /tmp/server.key
# The upstream base may already own the wildcard HTTPS listener. Its
# separate gateway echo fixture is launched directly on port 18080.
/etc/init.d/uhttpd stop
/usr/sbin/uhttpd -f -s 198.18.0.10:443 -C /tmp/server.crt -K /tmp/server.key -h "$root" -x /client -t 10 -T 5 >/tmp/elysium-ddns-publisher.log 2>&1 </dev/null &
echo $! >/tmp/elysium-ddns-publisher.pid
sleep 1
if ! kill -0 "$(cat /tmp/elysium-ddns-publisher.pid)"; then
    cat /tmp/elysium-ddns-publisher.log >&2
    exit 1
fi
'@
    # Route the fixture hostname locally without asking external DNS.
    $null=Guest "printf '\n198.18.0.10 api.cloudflare.com\n' >> /etc/hosts"
    (Digest $certificate)
}

function Test-ImageDdnsProviders {
    $facts.ddnsProviders=[ordered]@{status='RUNNING';phase='installed-dependencies';scope='packaged-Cloudflare-HTTPS-against-isolated-publisher-and-No-IP-configuration'}
    $proof=$facts.ddnsProviders
    $proof.packages=Guest @'
set -eu
for package in ddns-scripts-cloudflare ddns-scripts-noip curl ca-bundle; do apk info -e "$package"; done
for provider in cloudflare.com-v4 no-ip.com duckdns.org dynv6.com; do test -s "/usr/share/ddns/default/$provider.json"; done
for updater in update_cloudflare_com_v4.sh update_no-ip_com.sh; do test -x "/usr/lib/ddns/$updater"; done
curl --version
'@
    if($proof.packages -notmatch 'Protocols:.*\bhttps\b'){throw 'Packaged cURL has no HTTPS transport.'}
    $proof.phase='native-configuration'
    $wanSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $wanCsrf=''
    $login=WanRequest '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
    if($login.status -ne 200 -or !$login.body.authenticated){throw 'DDNS provider test login failed.'}
    $wanCsrf=$login.body.csrfToken
    $zone='elysium-fixture.example.org'
    $profile=@{id='cloudfixture';label='Cloudflare fixture';enabled=$true;provider='cloudflare';hostname="router.$zone";username='token';zoneName='unrelated.example.org';secret=@{mode='replace';value='fixture-token'}}
    $noIp=@{id='noipfixture';label='No-IP fixture';enabled=$false;provider='noIp';hostname="noip.$zone";username='fixture';secret=@{mode='replace';value='fixture-noip'}}
    $body=@{settings=@{routes=@();portForwards=@();vpn=@();dynamicDns=@($profile,$noIp)}}
    $before=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns'
    $denied=WanRequest '/api/v1/network/access' 'POST' $body
    if($denied.status -ne 400 -or (Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns') -cne $before){throw 'An unrelated Cloudflare DNS zone changed device settings.'}
    $proof.invalidZoneStatus=$denied.status
    $profile.zoneName=$zone
    $applied=WanRequest '/api/v1/network/access' 'POST' $body
    if($applied.status -ne 200){throw ('Valid DDNS provider profiles could not be applied: '+($applied.body|ConvertTo-Json -Compress))}
    $snapshot=WanRequest '/api/v1/network/access'
    $cloud=@($snapshot.body.dynamicDns|Where-Object id -ceq 'cloudfixture')
    $second=@($snapshot.body.dynamicDns|Where-Object id -ceq 'noipfixture')
    if($snapshot.status -ne 200 -or $cloud.Count -ne 1 -or $second.Count -ne 1 -or $cloud[0].hostname -cne "router.$zone" -or $cloud[0].zoneName -cne $zone -or $cloud[0].username -cne 'Bearer' -or !$cloud[0].secretConfigured -or $second[0].provider -cne 'noIp' -or !$second[0].secretConfigured -or ($snapshot.body|ConvertTo-Json -Depth 10 -Compress).Contains('fixture-token')){throw 'Native DDNS readback lost provider settings or revealed credentials.'}
    $proof.configuration=(Guest 'uci get ddns.ely_ddns_cloudfixture.domain; uci get ddns.ely_ddns_cloudfixture.lookup_host; uci get ddns.ely_ddns_noipfixture.service_name').Replace("`r`n","`n")
    if($proof.configuration -cne "router@$zone`nrouter.$zone`nno-ip.com"){throw 'Packaged DDNS domain representation differs.'}
    $undo=WanRequest "/api/v1/network/change/$($applied.body.change.transactionId)/undo" 'POST' @{}
    if($undo.status -ne 200 -or (Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/ddns') -cne $before){throw 'Undo did not restore original DDNS bytes.'}
    $proof.undoPreservedOriginalBytes=$true
    $applied=WanRequest '/api/v1/network/access' 'POST' $body
    if($applied.status -ne 200){throw 'DDNS profiles could not be reapplied after undo.'}
    $transaction=$applied.body.change.transactionId
    $proof.phase='isolated-https-publisher'
    $proof.fixtureCertificateSha256=Initialize-DdnsProviderPublisher
    $proof.phase='isolated-https-trust'
    $proof.tlsPreflight=Guest @'
set -eu
url='https://api.cloudflare.com/client/v4/zones?name=elysium-fixture.example.org'
code=0
curl -sS --max-time 8 --resolve api.cloudflare.com:443:198.18.0.10 -o /dev/null "$url" 2>/tmp/ddns-fixture-untrusted.err || code=$?
if [ "$code" -ne 60 ]; then
    echo "Unexpected TLS preflight exit code $code" >&2
    cat /tmp/ddns-fixture-untrusted.err >&2
    exit 1
fi
echo UNTRUSTED_CERTIFICATE_REJECTED
response=$(curl -fsS --max-time 8 --cacert /tmp/ddns-fixture-ca.pem -H 'Authorization: Bearer fixture-token' "$url")
if [ "$(printf '%s' "$response" | jsonfilter -e '@.result[0].id')" != 11111111111111111111111111111111 ]; then
    printf 'Unexpected HTTPS publisher response: %s\n' "$response" >&2
    exit 1
fi
echo TRUSTED_FIXTURE_REACHABLE
'@
    $end=(Get-Date).AddSeconds(85)
    do{
        $state=WanRequest '/api/v1/network/change'
        if($state.body.change.state -ceq 'stabilizing' -and $state.body.change.secondsRemaining -eq 0){$state=WanRequest "/api/v1/network/change/$transaction/complete" 'POST' @{}}
        if($state.body.change.state -ceq 'saved'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($state.body.change.state -cne 'saved'){throw 'DDNS provider profiles did not save.'}
    $proof.phase='packaged-provider-update'
    $null=Guest @'
set -eu
# The frozen client rejects RFC1918 publication unless this fixture-only
# global option is set. The production renderer leaves it untouched.
uci set ddns.global.upd_privateip='1'
uci set ddns.ely_ddns_cloudfixture.cacert='/tmp/ddns-fixture-ca.pem'
uci set ddns.ely_ddns_cloudfixture.retry_interval='1'
uci set ddns.ely_ddns_cloudfixture.retry_unit='seconds'
uci set ddns.ely_ddns_cloudfixture.retry_max_count='0'
uci commit ddns
/etc/init.d/ddns restart
'@
    $wan=Guest 'ubus call network.interface.wan status'|ConvertFrom-Json
    $proof.wanAddress=$wan.'ipv4-address'[0].address
    $end=(Get-Date).AddSeconds(45)
    do{
        $proof.publisher=Upstream 'cat /tmp/elysium-ddns-publisher.proof 2>/dev/null || true'
        if($proof.publisher -match ('(?m)^UPDATED '+[regex]::Escape($proof.wanAddress)+'\r?$')){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    if($proof.publisher -notmatch '(?m)^ZONE\r?$' -or $proof.publisher -notmatch '(?m)^RECORD\r?$' -or $proof.publisher -notmatch ('(?m)^UPDATED '+[regex]::Escape($proof.wanAddress)+'\r?$')){
        $proof.publisherLog=Upstream 'cat /tmp/elysium-ddns-publisher.log; true'
        $proof.transportDiagnostics=Guest 'nslookup api.cloudflare.com; logread -e ddns | tail -30; true'
        throw 'Packaged Cloudflare client did not update the expected fixture record over verified HTTPS.'
    }
    $proof.gateway=Test-ImageGateway 'after-ddns-provider-update'
    $proof.phase='complete';$proof.status='PASS'
}
