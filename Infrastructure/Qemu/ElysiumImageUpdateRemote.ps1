function Test-ImageUpdateRemote([string]$PreviousBoot){
    $facts.updateDownload=[ordered]@{status='RUNNING';phase='source'}
    $proof=$facts.updateDownload
    $signedPath=(Resolve-Path -LiteralPath $UploadManifest).ProviderPath
    $signed=Get-Content -LiteralPath $signedPath -Raw|ConvertFrom-Json
    $bundle=(Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $signedPath) $signed.bundle.filename)).ProviderPath
    $descriptor=Join-Path (Split-Path -Parent $signedPath) $signed.discovery.filename
    if($signed.status -cne 'BUILT' -or (Digest $bundle) -cne $signed.bundle.sha256 -or (Digest $descriptor) -cne $signed.discovery.sha256 -or $signed.manifestSha256 -cnotmatch '^[a-f0-9]{64}$'){throw 'Invalid remote release fixture.'}
    function Remote-Api([string]$Method='GET',[string]$Path='/api/v1/system/update/release',$Body=$null,[switch]$Anonymous,[switch]$NoCsrf){
        $parameters=@{Uri="http://127.0.0.1:$httpPort$Path";Method=$Method;TimeoutSec=10;SkipHttpErrorCheck=$true;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
        if(!$Anonymous){
            if($NoCsrf){
                # WebRequestSession can retain headers from preceding verified requests.
                $isolated=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
                $isolated.Cookies=$session.Cookies
                $parameters.WebSession=$isolated
            }else{$parameters.WebSession=$session}
        }
        if($Method -eq 'POST'){$parameters.ContentType='application/json';$parameters.Body=$Body|ConvertTo-Json -Compress;if(!$NoCsrf){$parameters.Headers['X-Elysium-CSRF']=$script:updateStatusCsrf}}
        $response=Invoke-WebRequest @parameters
        @{status=[int]$response.StatusCode;body=($response.Content|ConvertFrom-Json)}
    }
    function Start-Download([string]$Digest=$signed.manifestSha256){
        $response=Remote-Api 'POST' '/api/v1/system/update/task' @{action='download';manifestSha256=$Digest}
        if($response.status -ne 202 -or $response.body.task.state -cne 'accepted'){throw 'Download task was not admitted.'}
        $response.body.task
    }
    function Wait-Download($Admission,[string]$Expected='succeeded'){
        $end=(Get-Date).AddSeconds(240)
        do{
            $response=Remote-Api 'GET' '/api/v1/system/update/task'
            $task=$response.body.task
            if($response.status -ne 200 -or $task.id -cne $Admission.id){throw 'Download task identity changed.'}
            if($task.state -in @('succeeded','failed')){if($task.state -cne $Expected){throw ('Download outcome differs: '+($task|ConvertTo-Json -Compress))};return $task}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Download did not finish within its observation budget.'
    }
    function Publish-Descriptor([string]$Path){
        & scp @connection -O -P $upstreamPort $Path 'root@127.0.0.1:/tmp/elysium-gateway-www/releases/current.elyrel'
        if($LASTEXITCODE){throw 'Could not publish the isolated release descriptor.'}
    }
    function Set-RemoteChannel([string]$Value){
        $null=Guest "printf '%s' '$Value' > /etc/elysium/update/channel.json"
    }
    function Install-FixtureTrust {
        & scp @connection -O -P $sshPort $certificate 'root@127.0.0.1:/etc/ssl/certs/elysium-update-fixture.crt'
        if($LASTEXITCODE){throw 'Could not provision the private test CA.'}
    }
    $proof.anonymous=(Remote-Api -Anonymous).status
    if($proof.anonymous -ne 401){throw 'Release discovery did not require authorization.'}
    if($manifest.PSObject.Properties.Name -contains 'updateChannel'){
        $installedChannel=$manifest.updateChannel
        if($installedChannel.baseUrl -cne 'https://elysium-fixture.example.org:18443/releases' -or
            $installedChannel.sha256 -cnotmatch '^[a-f0-9]{64}$'){
            throw 'The isolated test requires its exact preconfigured update channel.'
        }
        $proof.factoryChannel=Guest 'sha256sum /etc/elysium/update/channel.json'
        if($proof.factoryChannel -cne ($installedChannel.sha256+'  /etc/elysium/update/channel.json')){
            throw 'The first boot did not read the channel baked into its factory image.'
        }
        $proof.factoryChannelBeforeTrust=Remote-Api
        if($proof.factoryChannelBeforeTrust.body.state -cne 'unavailable'){throw 'The unpublished, untrusted factory channel was available unexpectedly.'}
    }else{
        $proof.unconfigured=Remote-Api
        if($proof.unconfigured.status -ne 200 -or $proof.unconfigured.body.state -cne 'unconfigured'){throw 'An image without a configured channel should report unconfigured.'}
    }
    $compressed=Join-Path $case 'remote.elyupd.gz'
    $inputStream=[IO.File]::OpenRead($bundle)
    $outputStream=[IO.File]::Open($compressed,[IO.FileMode]::CreateNew)
    try{
        $gzip=[IO.Compression.GZipStream]::new($outputStream,[IO.Compression.CompressionLevel]::Fastest,$true)
        try{$inputStream.CopyTo($gzip)}finally{$gzip.Dispose()}
    }finally{$inputStream.Dispose();$outputStream.Dispose()}
    $proof.transportSha256=Digest $compressed
    & scp @connection -O -P $upstreamPort $compressed 'root@127.0.0.1:/tmp/remote.elyupd.gz'
    if($LASTEXITCODE){throw 'Could not stage the WAN fixture payload.'}
    $remotePayload="/tmp/elysium-gateway-www/releases/$($signed.manifestSha256).elyupd"
    $proof.publisherPayload=Upstream "set -eu; mkdir -p /tmp/elysium-gateway-www/releases; gzip -dc /tmp/remote.elyupd.gz > $remotePayload; rm /tmp/remote.elyupd.gz; sha256sum $remotePayload"
    if($proof.publisherPayload -notmatch "^$($signed.bundle.sha256) "){throw 'Publisher fixture differs from its verified host bundle.'}
    Remove-Item -LiteralPath $compressed
    Publish-Descriptor $descriptor
    $tlsDirectory=Join-Path $case 'tls'
    $null=[IO.Directory]::CreateDirectory($tlsDirectory)
    $tlsLinux=(& wsl -d Ubuntu-24.04 -u root --exec wslpath -a -u $tlsDirectory|Out-String).Trim()
    if($LASTEXITCODE){throw 'Could not resolve the test TLS directory.'}
    & wsl -d Ubuntu-24.04 -u root --exec /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=elysium-fixture.example.org -addext subjectAltName=DNS:elysium-fixture.example.org -keyout "$tlsLinux/server.key" -out "$tlsLinux/server.crt" 2>&1|Out-Null
    if($LASTEXITCODE){throw 'Could not create the isolated test TLS identity.'}
    $certificate=Join-Path $tlsDirectory 'server.crt'
    $privateKey=Join-Path $tlsDirectory 'server.key'
    $proof.tls=[ordered]@{certificateSha256=(Digest $certificate);privateKeyArchived=$false;fixtureTrustReprovisionedAfterUpgrade=$false}
    & scp @connection -O -P $upstreamPort $certificate $privateKey 'root@127.0.0.1:/tmp/'
    if($LASTEXITCODE){throw 'Could not provision the private WAN TLS fixture.'}
    Remove-Item -LiteralPath $privateKey
    $null=Upstream @'
set -eu
chmod 0600 /tmp/server.key
/usr/sbin/uhttpd -f -s 198.18.0.10:18443 -C /tmp/server.crt -K /tmp/server.key -h /tmp/elysium-gateway-www >/tmp/elysium-update-https.log 2>&1 </dev/null &
echo $! >/tmp/elysium-update-https.pid
sleep 1
kill -0 "$(cat /tmp/elysium-update-https.pid)"
'@
    $channel='{"schemaVersion":1,"baseUrl":"https://elysium-fixture.example.org:18443/releases"}'
    if(!$proof.Contains('factoryChannel')){Set-RemoteChannel $channel}
    $proof.tls.untrusted=Remote-Api
    if($proof.tls.untrusted.body.state -cne 'unavailable'){throw 'An untrusted TLS server was accepted.'}
    Install-FixtureTrust
    if($proof.Contains('factoryChannel')){
        $proof.factoryAvailable=Remote-Api
        if($proof.factoryAvailable.body.state -cne 'available' -or
            $proof.factoryAvailable.body.release.manifestSha256 -cne $signed.manifestSha256){
            throw 'The original factory channel did not discover the verified release.'
        }
    }
    $wrongHostname='{"schemaVersion":1,"baseUrl":"https://198.18.0.10:18443/releases"}'
    if($proof.Contains('factoryChannel')){ $null=Guest 'cp /etc/elysium/update/channel.json /tmp/factory-channel.json' }
    Set-RemoteChannel $wrongHostname
    $proof.tls.hostnameMismatch=Remote-Api
    if($proof.tls.hostnameMismatch.body.state -cne 'unavailable'){throw 'TLS hostname validation was bypassed.'}
    if($proof.Contains('factoryChannel')){
        $null=Guest 'cp /tmp/factory-channel.json /etc/elysium/update/channel.json; rm /tmp/factory-channel.json'
    }else{Set-RemoteChannel $channel}
    $proof.channelBefore=Guest 'sha256sum /etc/elysium/update/channel.json'
    if($proof.Contains('factoryChannel') -and $proof.channelBefore -cne $proof.factoryChannel){
        throw 'The factory channel has changed before its first verified release check.'
    }
    $proof.available=Remote-Api
    if($proof.available.body.state -cne 'available' -or $proof.available.body.release.manifestSha256 -cne $signed.manifestSha256 -or $proof.available.body.release.releaseCounter -cne [string]$signed.manifest.releaseCounter){throw 'Actual signed remote release was not discovered.'}
    $downloadIntent=@{action='download';manifestSha256=$signed.manifestSha256}
    $proof.downloadAnonymous=(Remote-Api 'POST' '/api/v1/system/update/task' $downloadIntent -Anonymous).status
    $proof.reusedSessionHadCsrfHeader=$session.Headers.Keys -contains 'X-Elysium-CSRF'
    $proof.missingCsrf=(Remote-Api 'POST' '/api/v1/system/update/task' $downloadIntent -NoCsrf).status
    $proof.urlOverride=(Remote-Api 'POST' '/api/v1/system/update/task' @{action='download';manifestSha256=$signed.manifestSha256;url='http://caller.invalid/other'}).status
    if($proof.downloadAnonymous -ne 401 -or $proof.missingCsrf -ne 403 -or $proof.urlOverride -ne 400){throw 'Download authorization or fixed-source binding was not enforced.'}
    $bad=[IO.File]::ReadAllBytes($descriptor);$bad[12]=$bad[12] -bxor 1
    $badDescriptor=Join-Path $case 'invalid-current.elyrel'
    [IO.File]::WriteAllBytes($badDescriptor,$bad)
    Publish-Descriptor $badDescriptor
    $proof.badSignature=Remote-Api
    if($proof.badSignature.body.state -cne 'unavailable' -or $null -ne $proof.badSignature.body.release){throw 'An unauthenticated release was offered.'}
    Publish-Descriptor $descriptor
    $proof.wrongSelection=Wait-Download (Start-Download ('0'*64)) 'failed'
    $null=Upstream "set -eu; mv $remotePayload /tmp/remote-complete.elyupd; dd if=/tmp/remote-complete.elyupd of=$remotePayload bs=65536 count=1 2>/dev/null"
    $proof.truncated=Wait-Download (Start-Download) 'failed'
    $proof.partialRemoved=Guest 'set -eu; test ! -e /mnt/elysium-data/system-update/.incoming.elyupd; test ! -e /mnt/elysium-data/system-update/candidate.elyupd; echo NO_DOWNLOAD_FILES'
    $null=Upstream "set -eu; rm $remotePayload; mv /tmp/remote-complete.elyupd $remotePayload"
    $proof.phase='download'
    $admission=Start-Download
    $proof.duplicate=(Remote-Api 'POST' '/api/v1/system/update/task' @{action='download';manifestSha256=$signed.manifestSha256}).status
    if($proof.duplicate -ne 409){throw 'Concurrent downloads were not excluded.'}
    $proof.completed=Wait-Download $admission
    $proof.guestDigest=Guest 'set -eu; test ! -e /mnt/elysium-data/system-update/.incoming.elyupd; sha256sum /mnt/elysium-data/system-update/candidate.elyupd'
    if($proof.guestDigest -notmatch "^$($signed.bundle.sha256) "){throw 'Downloaded bytes differ from the signed bundle.'}
    $proof.staged=Remote-Api 'GET' '/api/v1/system/update/upload'
    if(!$proof.staged.body.upload.canPrepare){throw 'Verified download was not staged.'}
    & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
    ManagementLink $false;$proof.wiredAfterReboot=WiredHealth $true;ManagementLink $true
    $proof.bootAfter=Boot $PreviousBoot
    Login-UpdateStatus
    $proof.afterReboot=Guest 'sha256sum /mnt/elysium-data/system-update/candidate.elyupd'
    if($proof.afterReboot -cne $proof.guestDigest){throw 'Downloaded staging did not survive reboot.'}
    Test-ImageUpdateTasks $proof.bootAfter
    $proof.tls.afterUpgradeBeforeFixtureTrust=Remote-Api
    if($proof.tls.afterUpgradeBeforeFixtureTrust.body.state -cne 'unavailable'){throw 'The private test CA unexpectedly migrated into the candidate.'}
    # Only the test harness provisions this private CA. Production uses its installed CA bundle.
    Install-FixtureTrust
    $proof.tls.fixtureTrustReprovisionedAfterUpgrade=$true
    $proof.afterUpdate=Remote-Api
    if($proof.afterUpdate.body.state -cne 'upToDate' -or $null -ne $proof.afterUpdate.body.release){throw 'Confirmed update was offered for another download.'}
    $proof.channelAfter=Guest 'sha256sum /etc/elysium/update/channel.json'
    if($proof.channelAfter -cne $proof.channelBefore){throw 'Installed channel changed during upgrade.'}
    $discard=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/upload" -Method DELETE -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:updateStatusCsrf} -SkipHttpErrorCheck -TimeoutSec 10
    if($discard.StatusCode -ne 200){throw 'Downloaded staging could not be discarded.'}
    $proof.discardStatus=[int]$discard.StatusCode
    $proof.afterDiscard=Guest 'set -eu; test ! -e /mnt/elysium-data/system-update/candidate.elyupd; echo DOWNLOAD_REMOVED'
    if((Digest $bundle) -cne $signed.bundle.sha256){throw 'Remote test changed its host input.'}
    $proof.gateway=Test-ImageGateway 'after-download-and-update'
    $proof.status='PASS';$proof.phase='complete'
}
