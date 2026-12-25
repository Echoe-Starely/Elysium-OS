# Custom LAN through the actual wired client, including undo and signed upgrade.
function Test-ImageHomeNetwork {
    $facts.homeNetwork=[ordered]@{status='RUNNING';phase='initial';gateways=@();lostChangeReplies=@()}
    $proof=$facts.homeNetwork
    $oldHttp=$httpPort;$oldSsh=$sshArgs
    $newHttp=Port;$newSsh=Port
    $homePort=$oldHttp
    $script:homeSession=$null;$script:homeCsrf=''
    $tunnel=$null
    function Home-Api([string]$Path,[string]$Method='GET',$Body=$null){
        $params=@{Uri="http://127.0.0.1:$homePort$Path";Method=$Method;TimeoutSec=12;SkipHttpErrorCheck=$true;WebSession=$script:homeSession;Headers=@{Origin="http://127.0.0.1:$homePort"}}
        if($Method -ne 'GET'){$params.ContentType='application/json';$params.Body=$Body|ConvertTo-Json -Compress -Depth 12;if($script:homeCsrf){$params.Headers['X-Elysium-CSRF']=$script:homeCsrf}}
        $response=Invoke-WebRequest @params
        @{status=[int]$response.StatusCode;body=($response.Content|ConvertFrom-Json)}
    }
    function Home-Login {
        $script:homeCsrf=''
        $end=(Get-Date).AddSeconds(20)
        do{
            $script:homeSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
            try{
                $login=Home-Api '/api/v1/auth/login' 'POST' @{username='Elysium';password='abc123'}
                if($login.status -eq 200 -and $login.body.authenticated){$script:homeCsrf=$login.body.csrfToken;return}
            }catch{}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Could not log in at the current LAN address.'
    }
    function Home-Lease([string]$Address){
        ManagementLink $false
        try{
            $null=Client 'ubus call network.interface.wan down; ubus call network.interface.wan up'
            $end=(Get-Date).AddSeconds(35)
            do{
                $lease=Client 'ubus call network.interface.wan status'|ConvertFrom-Json
                if($lease.up -and $lease.data.dhcpserver -ceq $Address){return $lease}
                Start-Sleep -Milliseconds 500
            }while((Get-Date) -lt $end)
            throw 'The wired client did not acquire a lease from the selected LAN.'
        }finally{ManagementLink $true}
    }
    function Home-Gateway([string]$Address){
        $dns=Client "nslookup -type=A elysium-fixture.example.org $Address"
        $nonce=[Guid]::NewGuid().ToString('N')
        $echo=Client "wget -T 3 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?$nonce'"|ConvertFrom-Json
        if($dns -notmatch '198\.18\.0\.10' -or $echo.nonce -cne $nonce -or $echo.peer -notmatch '^10\.70\.1\.1[0-9]{2}$'){throw 'Custom LAN client DNS/NAT failed.'}
        $proof.gateways+=,@{address=$Address;dns=$dns;echo=$echo}
    }
    function Home-Change([string]$Path,$Body){
        try{
            $response=Home-Api $Path 'POST' $Body
            if($response.status -ne 200){throw ('Home change was refused: '+($response.body|ConvertTo-Json -Compress -Depth 8))}
        }catch{
            # The old address or service may disappear before its reply reaches us.
            # Acceptance is established only by the authenticated new-address state.
            $proof.lostChangeReplies+=,$_.Exception.GetType().Name
        }
    }
    function Home-Task([string]$Action){
        $response=Home-Api '/api/v1/system/update/task' 'POST' @{action=$Action;manifestSha256=$signed.manifestSha256}
        if($response.status -ne 202){throw 'Custom LAN update task was not admitted.'}
        $admitted=$response.body.task
        if($Action -eq 'restart'){return $admitted}
        $end=(Get-Date).AddSeconds(120)
        do{
            $read=Home-Api '/api/v1/system/update/task';$task=$read.body.task
            if($read.status -ne 200 -or $task.id -cne $admitted.id){throw 'Custom LAN update task identity changed.'}
            if($task.state -eq 'succeeded'){return $task}
            if($task.state -eq 'failed'){throw 'Custom LAN update task failed.'}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Custom LAN update task timed out.'
    }
    try{
        Home-Login
        $original=Home-Api '/api/v1/network/home'
        if($original.status -ne 200 -or $original.body.settings.routerAddress -cne '10.0.11.11'){throw 'Unexpected original home network.'}
        $proof.original=$original.body
        $proof.originalHashes=Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/elysium/auth/admin.json'
        $start=[Diagnostics.ProcessStartInfo]::new('ssh');$start.UseShellExecute=$false;$start.CreateNoWindow=$true
        $start.RedirectStandardError=$true
        foreach($arg in ($clientArgs+@('-N','-o','ExitOnForwardFailure=yes','-L',"127.0.0.1:${newHttp}:192.168.8.1:80",'-L',"127.0.0.1:${newSsh}:192.168.8.1:22"))){$start.ArgumentList.Add([string]$arg)}
        $tunnel=[Diagnostics.Process]::Start($start)
        $settings=@{routerAddress='192.168.8.1';prefixLength=24;addressAssignment=@{mode='automatic';start='192.168.8.50';end='192.168.8.99';leaseHours=12};dns=@{mode='router'};ipv6='disabled'}
        $proof.phase='change-and-undo'
        Home-Change '/api/v1/network/home' @{settings=$settings}
        $proof.firstLease=Home-Lease '192.168.8.1'
        $homePort=$newHttp;Home-Login
        $change=Home-Api '/api/v1/network/change'
        if($change.status -ne 200 -or !$change.body.change.canUndo){throw 'Custom LAN did not retain the undo transaction.'}
        $proof.firstChange=$change.body.change
        Home-Gateway '192.168.8.1'
        Home-Change "/api/v1/network/change/$($change.body.change.transactionId)/undo" @{}
        $proof.undoLease=Home-Lease '10.0.11.11'
        $homePort=$oldHttp;Home-Login
        $proof.undo=(Home-Api '/api/v1/network/change').body.change
        $proof.undoHashes=Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/elysium/auth/admin.json'
        if($proof.undo.state -cne 'reverted' -or $proof.undoHashes -cne $proof.originalHashes){throw 'LAN undo failed to restore the original bytes.'}
        $proof.phase='change-and-save'
        Home-Change '/api/v1/network/home' @{settings=$settings}
        $proof.savedLease=Home-Lease '192.168.8.1'
        $homePort=$newHttp;Home-Login
        $end=(Get-Date).AddSeconds(75)
        do{
            $saved=Home-Api '/api/v1/network/change'
            if($saved.body.change.state -eq 'stabilizing' -and $saved.body.change.secondsRemaining -eq 0){$saved=Home-Api "/api/v1/network/change/$($saved.body.change.transactionId)/complete" 'POST' @{}}
            if($saved.body.change.state -eq 'saved'){break}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        if($saved.body.change.state -cne 'saved'){throw 'Custom LAN was not saved after its normal undo window.'}
        $proof.saved=$saved.body.change
        $sshArgs=$connection+@('-p',[string]$newSsh,'root@127.0.0.1')
        $proof.listenAddress=Guest '/usr/sbin/elysiumd --console-listen-address'
        if($proof.listenAddress -cne '192.168.8.1:80'){throw 'Console did not bind the effective private LAN.'}
        Home-Gateway '192.168.8.1'
        $proof.configurationBefore=Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/elysium/auth/admin.json /etc/elysium/access-policy.json /etc/config/dropbear /etc/dropbear/authorized_keys'
        $proof.programBefore=Guest 'sha256sum /usr/sbin/elysiumd /usr/sbin/elysium-networkd'
        $before=Boot
        ManagementLink $false
        & ssh @sshArgs 'sync && reboot' 2>$null|Out-Null
        $proof.bootAfterSaved=Boot $before
        $proof.afterSavedRebootLease=Home-Lease '192.168.8.1';Home-Login
        Home-Gateway '192.168.8.1'
        Test-ImageDataGrowth 'after-custom-lan-restart'
        $proof.phase='signed-update-at-custom-address'
        $signedPath=(Resolve-Path -LiteralPath $HomeUpdateManifest).ProviderPath
        $signed=Get-Content -LiteralPath $signedPath -Raw|ConvertFrom-Json
        $bundle=Join-Path (Split-Path -Parent $signedPath) $signed.bundle.filename
        if((Digest $bundle) -cne $signed.bundle.sha256){throw 'Custom LAN update input differs.'}
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$homePort/api/v1/system/update/upload" -Method POST -ContentType application/octet-stream -InFile $bundle -WebSession $script:homeSession -Headers @{Origin="http://127.0.0.1:$homePort";'X-Elysium-CSRF'=$script:homeCsrf} -SkipHttpErrorCheck -TimeoutSec 360
        if($response.StatusCode -ne 201){throw 'Custom LAN signed upload failed.'}
        $proof.upload=$response.Content|ConvertFrom-Json
        $proof.prepared=Home-Task 'prepare';$proof.scheduled=Home-Task 'schedule'
        ManagementLink $false
        $proof.restart=Home-Task 'restart'
        $proof.bootAfterUpdate=Boot $proof.bootAfterSaved
        $proof.afterUpdateLease=Home-Lease '192.168.8.1';Home-Login
        $end=(Get-Date).AddSeconds(65)
        do{
            $proof.confirmed=(Home-Api '/api/v1/system/update/status').body
            if($proof.confirmed.phase -ceq 'confirmed'){break}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        if($proof.confirmed.phase -cne 'confirmed' -or $proof.confirmed.current.slot -cne 'B' -or $proof.confirmed.current.releaseCounter -cne [string]$signed.manifest.releaseCounter){throw 'Update health did not confirm at the custom LAN address.'}
        $proof.configurationAfter=Guest 'sha256sum /etc/config/network /etc/config/dhcp /etc/elysium/auth/admin.json /etc/elysium/access-policy.json /etc/config/dropbear /etc/dropbear/authorized_keys'
        Test-ImageDataGrowth 'after-custom-lan-update'
        $proof.programAfter=Guest 'sha256sum /usr/sbin/elysiumd /usr/sbin/elysium-networkd'
        $proof.current=(Home-Api '/api/v1/network/home').body
        if($proof.programAfter -cne $proof.programBefore -or $proof.configurationAfter -cne $proof.configurationBefore -or $proof.current.settings.routerAddress -cne '192.168.8.1'){throw 'Custom LAN configuration changed during upgrade.'}
        $proof.anonymousSsh=(& ssh @sshArgs -o PreferredAuthentications=none -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no 'true' 2>&1|Out-String).Trim()
        if($LASTEXITCODE -eq 0 -or $proof.anonymousSsh -notmatch 'Permission denied'){throw 'Custom LAN upgrade exposed unauthenticated SSH.'}
        Home-Gateway '192.168.8.1'
        $proof.wanManagement=Upstream "if wget -T 2 -q -O /tmp/wan-admin-check http://$($proof.gateways[-1].echo.peer)/healthz >/dev/null 2>&1; then exit 41; else echo WAN_BLOCKED; fi"
        if($proof.wanManagement -cne 'WAN_BLOCKED' -or (Digest $bundle) -cne $signed.bundle.sha256){throw 'WAN management was exposed or the bundle input changed.'}
        $proof.status='PASS';$proof.phase='complete'
    }finally{
        ManagementLink $true
        if($tunnel -and !$tunnel.HasExited){$tunnel.Kill();$tunnel.WaitForExit()}
        if($tunnel){$tunnel.Dispose()}
    }
}
