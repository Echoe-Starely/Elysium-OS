function Test-ImageApplicationData([string]$Stage,[switch]$First){
    if(!$facts.Contains('applicationData')){$facts.applicationData=[ordered]@{status='RUNNING';observations=@()}}
    $proof=$facts.applicationData
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $login=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort"} -SkipHttpErrorCheck -TimeoutSec 10
    if($login.StatusCode -ne 200){throw 'Application-data pool test login failed.'}
    $csrf=($login.Content|ConvertFrom-Json).csrfToken
    $uri="http://127.0.0.1:$httpPort/api/v1/storage/pool"
    if($First){
        $proof.anonymous=(Invoke-WebRequest -Uri $uri -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        $proof.write=(Invoke-WebRequest -Uri $uri -Method POST -ContentType application/json -Body '{}' -WebSession $session -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$csrf} -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        if($proof.anonymous -ne 401 -or $proof.write -ne 405){throw 'Pool observation bypassed authentication or allowed writes.'}
        $proof.refusals=Guest @'
set -eu
test ! -e /mnt/elysium-data/applications
if /usr/sbin/elysiumd --application-data-directory ../escape >/dev/null 2>&1; then exit 41; fi
if /usr/sbin/elysiumd --application-data-directory elysium.missing >/dev/null 2>&1; then exit 42; fi
test ! -e /mnt/elysium-data/applications
echo INVALID_AND_UNINSTALLED_REFUSED
'@
        $proof.path=Guest '/usr/sbin/elysiumd --application-data-directory elysium.system'
        if($proof.path -cne '/mnt/elysium-data/applications/elysium.system'){throw 'Application data did not use its fixed shared path.'}
        $nonce=[Guid]::NewGuid().ToString('N')
        $proof.marker=$nonce
        $null=Guest "set -eu; umask 077; printf '%s' '$nonce' > /mnt/elysium-data/applications/elysium.system/settings.json; mkdir /mnt/elysium-data/applications/elysium.system/database; printf '%s' '$nonce' > /mnt/elysium-data/applications/elysium.system/database/fixture.db; sync"
        $proof.before=Guest 'sha256sum /mnt/elysium-data/applications/elysium.system/settings.json /mnt/elysium-data/applications/elysium.system/database/fixture.db'
        $proof.linkRefusal=Guest @'
set -eu
mkdir /tmp/application-data-outside
mv /mnt/elysium-data/applications /mnt/elysium-data/applications.saved
ln -s /tmp/application-data-outside /mnt/elysium-data/applications
result=0
/usr/sbin/elysiumd --application-data-directory elysium.system >/dev/null 2>&1 || result=$?
rm /mnt/elysium-data/applications
mv /mnt/elysium-data/applications.saved /mnt/elysium-data/applications
test "$result" -ne 0
test ! -e /tmp/application-data-outside/elysium.system
rmdir /tmp/application-data-outside
echo LINK_REFUSED_WITHOUT_EXTERNAL_WRITE
'@
        $proof.missingVolume=Guest @'
set -eu
sync
umount /mnt/elysium-data
result=0
/usr/sbin/elysiumd --application-data-directory elysium.system >/dev/null 2>&1 || result=$?
fallback=0
test ! -e /mnt/elysium-data/applications || fallback=1
test "$result" -ne 0
test "$fallback" -eq 0
echo MISSING_VOLUME_REFUSED_NO_SLOT_FALLBACK
'@
        try{
            $proof.unmountedRead=(Invoke-WebRequest -Uri $uri -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
            if($proof.unmountedRead -ne 503){throw 'Missing shared volume did not report storage unavailable.'}
        }finally{$proof.remounted=Guest '/usr/sbin/elysiumd --system-mount-data'|ConvertFrom-Json}
    }
    $path=Guest '/usr/sbin/elysiumd --application-data-directory elysium.system'
    $after=Guest 'sha256sum /mnt/elysium-data/applications/elysium.system/settings.json /mnt/elysium-data/applications/elysium.system/database/fixture.db'
    if($path -cne $proof.path -or $after -cne $proof.before){throw 'Application data or identity did not survive.'}
    $response=Invoke-WebRequest -Uri $uri -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
    if($response.StatusCode -ne 200 -or ($response.Headers['Cache-Control'] -join ',') -notmatch 'no-store'){throw 'Storage observation unavailable or cacheable.'}
    $pool=$response.Content|ConvertFrom-Json
    if($pool.schemaVersion -ne 1 -or $pool.source -cne 'openwrt' -or !$pool.readOnly -or $pool.quotaSupported -or $pool.resizeSupported -or $pool.capacityBytes -le 2GB -or $pool.usedBytes+$pool.availableBytes+$pool.reservedBytes -ne $pool.capacityBytes -or $response.Content -match '/mnt/|/dev/|ext4'){throw 'Shared-space observation invented geometry or exposed private paths.'}
    $disk=Guest 'df -k /mnt/elysium-data | tail -n 1'
    $parts=$disk -split '\s+'
    if([UInt64]$parts[1]*1024 -ne $pool.capacityBytes){throw 'Pool capacity differs from an independent df observation.'}
    $proof.observations+=,@{stage=$Stage;pool=$pool;df=$disk;files=$after;path=$path}
    if($Stage -ceq 'after-candidate-confirmation'){$proof.status='PASS'}
    Write-Host ('Application shared data verified: '+$Stage)
}
