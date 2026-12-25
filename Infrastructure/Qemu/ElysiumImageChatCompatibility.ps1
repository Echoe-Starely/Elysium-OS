function Test-ImageChatCompatibility {
    $facts.phase='chat-container-compatibility'
    $proof=[ordered]@{status='RUNNING';externalConnections=$false;uploads=@()}
    $facts.chatCompatibility=$proof
    $release=Join-Path (Split-Path -Parent $project) 'Elysium-chat/release/openwrt'
    $archive=Join-Path $release 'images.tar'
    $policy=Join-Path $release 'chrome-seccomp.json'
    if((Digest $archive) -cne '2bc4f1a0ba760aa3ffc21f8639a934d0bf2670eb1122def5dce3dd3ffd0df66d' -or
        (Digest $policy) -cne 'c9f653ae6bfc4cd05c249fcd85b1742a9b36d7bb627cfe663806174b7fa6bb67'){
        throw 'The verified local Chat compatibility sample changed.'
    }
    $origin="http://127.0.0.1:$httpPort"
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $login=Invoke-WebRequest -Uri "$origin/api/v1/auth/login" -Method POST -WebSession $session -Headers @{Origin=$origin} -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -TimeoutSec 12
    $token=($login.Content | ConvertFrom-Json).csrfToken
    if($login.StatusCode -ne 200 -or !$token){throw 'Login to the isolated system did not succeed.'}
    $headers=@{Origin=$origin;'X-Elysium-CSRF'=$token}
    $pool=(Invoke-WebRequest -Uri "$origin/api/v1/storage/pool" -WebSession $session -TimeoutSec 12).Content|ConvertFrom-Json
    if($pool.availableBytes -lt 6GB){throw 'The isolated Data volume is too small to unpack the Chat image.'}
    $proof.availableBytes=$pool.availableBytes
    $engineUri="$origin/api/v1/containers/engine"
    $engine=Invoke-WebRequest -Uri $engineUri -WebSession $session -Method PUT -ContentType application/json -Headers $headers -Body '{"enabled":true}' -TimeoutSec 25
    if($engine.StatusCode -ne 200){throw 'The native container engine refused activation.'}
    $end=(Get-Date).AddSeconds(75)
    do {
        $status=Invoke-WebRequest -Uri "$origin/api/v1/containers/status" -WebSession $session -TimeoutSec 8
        $runtime=$status.Content|ConvertFrom-Json
        if($runtime.state -ceq 'running'){break}
        Start-Sleep -Milliseconds 400
    } while((Get-Date) -lt $end)
    if($runtime.state -cne 'running'){throw 'The native container engine did not become ready.'}
    $proof.runtime=$runtime
    $proof.networkBefore=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    foreach($inputFile in @(@{token='ZWx5c2l1bS1jaGF0LWZpeHR1cmUudGFy';path=$archive},@{token='ZWx5c2l1bS1jaGF0LWNocm9tZS1zZWNjb21wLmpzb24';path=$policy})){
        $reply=Invoke-WebRequest -Uri "$origin/api/v1/storage/files/upload?file=$($inputFile.token)" -WebSession $session -Method POST -ContentType application/octet-stream -Headers $headers -InFile $inputFile.path -SkipHttpErrorCheck -TimeoutSec 540
        $received=$reply.Content|ConvertFrom-Json
        $bytes=(Get-Item -LiteralPath $inputFile.path).Length
        if($reply.StatusCode -ne 201 -or $received.bytes -ne $bytes){throw "The guest did not store the full checked Chat sample ($($reply.StatusCode))."}
        $proof.uploads+=,@{status=201;bytes=$bytes}
    }
    $sidecar=Join-Path $PSScriptRoot 'fixtures/chat-compatibility.sh'
    $frozenShell=Join-Path $case 'inputs/chat-compatibility.sh'
    Copy-Item -LiteralPath $sidecar -Destination $frozenShell
    $proof.probeSha256=Digest $frozenShell
    $command=[IO.File]::ReadAllText($frozenShell)
    $proof.guest=(& ssh @sshArgs $command 2>&1 | Out-String).Trim()
    $proof.probeExitCode=$LASTEXITCODE
    if($proof.probeExitCode){throw "Compatibility probe exited with code $($proof.probeExitCode). $($proof.guest)"}
    if($proof.guest -notmatch 'CHAT_RELEASE_IMPORTED' -or $proof.guest -notmatch 'CHAT_BROWSER_SANDBOX_CONFIRMED' -or $proof.guest -notmatch 'CHAT_LOOPBACK_HEALTH_READY'){
        throw 'The fixed diagnostic did not report every readiness condition.'
    }
    $proof.networkAfter=Guest 'sha256sum /etc/config/network /etc/config/firewall /etc/config/dhcp'
    if($proof.networkBefore -cne $proof.networkAfter){throw 'Compatibility changed gateway configuration.'}
    $proof.status='PASS'
}
