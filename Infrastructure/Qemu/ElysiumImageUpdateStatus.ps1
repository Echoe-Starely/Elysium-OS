# New update observation API on a fresh image and after a real program update.
# The complete failure matrix remains the separately accepted phase274 gate.
function Test-ImageUpdateStatus([string]$PreviousBoot){
    $facts.updateStatus=[ordered]@{scope=if($UpdateManifest){'normal-version-update-and-status-api'}else{'fresh-installed-status-api'};phase='authentication'}
    $proof=$facts.updateStatus
    $target=Get-Content -LiteralPath $UpdateStatusPackageManifest -Raw|ConvertFrom-Json
    $payload=Get-Content -LiteralPath $UpdateStatusPayloadReceipt -Raw|ConvertFrom-Json
    if($payload.status -cne 'PASS' -or $payload.sourceApkSha256 -cne $target.package.sha256 -or $payload.sourceManifestSha256 -cne (Digest $UpdateStatusPackageManifest)){throw 'Extracted program receipt differs from its package input.'}
    Copy-Item -LiteralPath $UpdateStatusPackageManifest -Destination (Join-Path $inputDirectory 'update-status-package.json')
    Copy-Item -LiteralPath $UpdateStatusPayloadReceipt -Destination (Join-Path $inputDirectory 'update-status-payload.json')
    $proof.packageReceiptSha256=Digest $UpdateStatusPackageManifest
    $proof.extractedPayloadReceiptSha256=Digest $UpdateStatusPayloadReceipt
    $expectedVersion=$target.package.version
    if($expectedVersion -notmatch '^[A-Za-z0-9._+-]{1,64}$'){throw 'Unsafe target package version.'}
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    function Update-Api([string]$Method='GET',[string]$Body='',[switch]$Anonymous){
        $params=@{Uri="http://127.0.0.1:$httpPort/api/v1/system/update/status";Method=$Method;TimeoutSec=10;SkipHttpErrorCheck=$true;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
        if(!$Anonymous){$params.WebSession=$session}
        if($Method -ne 'GET'){$params.ContentType='application/json';$params.Body=$Body;$params.Headers['X-Elysium-CSRF']=$script:updateStatusCsrf}
        Invoke-WebRequest @params
    }
    function Login-UpdateStatus{
        $params=@{Uri="http://127.0.0.1:$httpPort/api/v1/auth/login";Method='POST';ContentType='application/json';Body='{"username":"Elysium","password":"abc123"}';TimeoutSec=10;SkipHttpErrorCheck=$true;WebSession=$session;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
        $end=(Get-Date).AddSeconds(20)
        do{try{$response=Invoke-WebRequest @params;if($response.StatusCode -eq 200){$script:updateStatusCsrf=($response.Content|ConvertFrom-Json).csrfToken;return}}catch{};Start-Sleep -Milliseconds 250}while((Get-Date) -lt $end)
        throw 'Update status session login failed.'
    }
    $proof.configurationBefore=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system'
    if($UpdateManifest){
        $old=Update-Api -Anonymous
        $oldExpected=if($ValidateUpdateCoordination -or $ValidateUpdateData){401}else{404}
        if($old.StatusCode -ne $oldExpected){throw 'Baseline update API differs from its fixture version.'}
        $proof.oldEndpointStatus=$old.StatusCode
        $signed=Get-Content -LiteralPath $UpdateManifest -Raw|ConvertFrom-Json
        $bundle=(Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $UpdateManifest).ProviderPath) $signed.bundle.filename)).ProviderPath
        if($signed.status -cne 'BUILT' -or !$signed.development -or (Digest $bundle) -cne $signed.bundle.sha256 -or $signed.manifest.version -cne $expectedVersion){throw 'New API signed image differs from target receipt.'}
        $proof.bundleSha256=$signed.bundle.sha256
        $guestBundle=if($ValidateUpdateData){'/mnt/elysium-data/system-update/fixture.elyupd'}else{'/tmp/update-status.elyupd'}
        if($ValidateUpdateData){
            $facts.updateData=[ordered]@{status='RUNNING';source=(Test-ImageDataMount)}
            $marker=[Guid]::NewGuid().ToString('N')
            $null=Guest "set -eu; umask 077; printf '%s\n' '$marker' > /mnt/elysium-data/system-update/persistence.marker; sync"
        }
        $compressed=Join-Path $case 'update-status.elyupd.gz'
        $src=[IO.File]::OpenRead($bundle);$dst=[IO.File]::Create($compressed)
        try{$gzip=[IO.Compression.GZipStream]::new($dst,[IO.Compression.CompressionLevel]::Fastest,$true);try{$src.CopyTo($gzip)}finally{$gzip.Dispose()}}finally{$src.Dispose();$dst.Dispose()}
        function Send-StatusBundle {
            $start=[Diagnostics.ProcessStartInfo]::new('ssh');$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.RedirectStandardInput=$true;$start.RedirectStandardError=$true
            foreach($arg in $sshArgs){$start.ArgumentList.Add([string]$arg)}
            $start.ArgumentList.Add('cat >/tmp/update-status.elyupd.gz')
            $send=[Diagnostics.Process]::Start($start);$stream=[IO.File]::OpenRead($compressed)
            try{$stream.CopyTo($send.StandardInput.BaseStream);$send.StandardInput.Close();if(!$send.WaitForExit(120000)){$send.Kill();throw 'Status update transport timed out.'};if($send.ExitCode){throw $send.StandardError.ReadToEnd()}}finally{$stream.Dispose();$send.Dispose()}
            $check=Guest ('set -eu; umask 077; gzip -dc /tmp/update-status.elyupd.gz >BUNDLE; rm /tmp/update-status.elyupd.gz; sync; sha256sum BUNDLE'.Replace('BUNDLE',$guestBundle))
            if($check -notmatch "^$($signed.bundle.sha256) "){throw 'New API bundle transport checksum differs.'}
        }
        Send-StatusBundle
        $proof.phase='prepare-new-program'
        if($ValidateUpdateCoordination){Login-UpdateStatus;Test-ImageUpdateCoordination}
        if($ValidateUpdateData){$facts.updateData.filesBefore=Get-ImageDataProof $guestBundle}
        $proof.prepared=Guest "/usr/sbin/elysiumd --system-update-prepare $guestBundle"|ConvertFrom-Json
        $proof.armed=Guest '/usr/sbin/elysiumd --system-update-arm'|ConvertFrom-Json
        & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
        ManagementLink $false;$proof.wiredAfterUpdate=WiredHealth $true;ManagementLink $true
        $precedingBoot=if($ValidateUpdateCoordination){$facts.updateCoordination.bootAfterCancelledReboot}else{$PreviousBoot}
        $proof.bootAfterUpdate=Boot $precedingBoot
        Remove-Item -LiteralPath $compressed
        $proof.bundleAfter=Digest $bundle
        if($proof.bundleAfter -cne $proof.bundleSha256){throw 'New API source bundle changed.'}
    }
    $end=(Get-Date).AddSeconds(20)
    do{try{$anon=Update-Api -Anonymous;if($anon.StatusCode -eq 401){break}}catch{};Start-Sleep -Milliseconds 250}while((Get-Date) -lt $end)
    if($anon.StatusCode -ne 401){throw 'Update status is not protected by login.'}
    $proof.unauthenticatedStatus=$anon.StatusCode
    Login-UpdateStatus
    $end=(Get-Date).AddSeconds(65)
    do{
        $response=Update-Api
        if($response.StatusCode -ne 200){throw ('Update state observation failed: '+$response.Content)}
        $snapshot=$response.Content|ConvertFrom-Json
        if(!$UpdateManifest -or $snapshot.phase -ceq 'confirmed'){break}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    $expectedSlot=if($UpdateManifest){'B'}else{'A'}
    $expectedPhase=if($UpdateManifest){'confirmed'}else{'idle'}
    $expectedCounter=if($UpdateManifest){[string]$signed.manifest.releaseCounter}else{[string]$manifest.installedReleaseCounter}
    if($snapshot.current.version -cne $expectedVersion -or $snapshot.current.slot -cne $expectedSlot -or $snapshot.phase -cne $expectedPhase -or !$snapshot.available -or $snapshot.source -cne 'openwrt' -or !$snapshot.readOnly -or $snapshot.writeEnabled -or $snapshot.current.releaseCounter -isnot [string] -or $snapshot.current.releaseCounter -cne $expectedCounter){throw 'Native update snapshot differs from the installed system.'}
    if($response.Content -match 'configurationSha256|publicKey|admin.json|/etc/|password'){throw 'Update API exposed private configuration.'}
    $proof.snapshot=$snapshot
    $write=Update-Api 'POST' '{}'
    if($write.StatusCode -ne 405){throw 'Update observation accepted an HTTP write.'}
    $proof.writeStatus=$write.StatusCode
    if(!$UpdateManifest){$proof.noUpdateLockCreatedByObservation=Guest 'set -eu; test ! -e /tmp/elysium-system-update.lock; echo NO_UPDATE_LOCK_CREATED'}
    $proof.actualInstalledPackage=Guest @'
set -eu
version=$(jsonfilter -i /etc/elysium/image.json -e '@.package.version')
apk --repositories-file /dev/null info -e "elysiumd=$version" >/dev/null
printf 'Installed APK verified: elysiumd=%s\n' "$version"
sha256sum /usr/sbin/elysiumd /usr/sbin/elysium-networkd
cat /proc/cmdline
'@
    if($proof.actualInstalledPackage -notmatch [regex]::Escape($payload.files.'usr/sbin/elysiumd'.sha256) -or $proof.actualInstalledPackage -notmatch [regex]::Escape($payload.files.'usr/sbin/elysium-networkd'.sha256)){throw 'Installed program differs from the extracted package binary.'}
    $device=if($UpdateManifest){'/dev/vda3'}else{'/dev/vda2'}
    $proof.actualFilesystem=Guest ("/usr/sbin/tune2fs -l $device | grep 'Filesystem UUID'")
    if($proof.actualFilesystem -notmatch [regex]::Escape($manifest.layout.partitions.$expectedSlot.partuuid) -and $UpdateManifest){throw 'Updated filesystem identity differs from its slot.'}
    $proof.configurationAfter=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/config/firewall /etc/config/system'
    if($proof.configurationBefore -cne $proof.configurationAfter){throw 'New API installation or observations changed core settings.'}
    $proof.gateway=Test-ImageGateway 'after-update-status-observation'
    if($ValidateUpdateData){Complete-ImageUpdateData $guestBundle $proof.bootAfterUpdate}
    if($ValidateRemoteUpdate){Test-ImageUpdateRemote $PreviousBoot}elseif($UploadManifest){Test-ImageUpdateUpload $PreviousBoot}
    $proof.phase='complete';$proof.status='PASS'
}
