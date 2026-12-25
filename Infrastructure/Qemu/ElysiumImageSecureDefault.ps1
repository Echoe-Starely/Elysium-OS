function Test-ImageSecureDefault {
    $facts.secureDefault=[ordered]@{status='RUNNING';sshBanners=@();gateways=@()}
    $secure=$facts.secureDefault
    function Assert-SshClosed {
        $tcp=[Net.Sockets.TcpClient]::new()
        try{
            $connected=$tcp.ConnectAsync('127.0.0.1',$sshPort)
            if(!$connected.Wait(2000)){throw 'SSH proxy connection did not settle.'}
            $stream=$tcp.GetStream();$stream.ReadTimeout=1500
            $buffer=[byte[]]::new(128)
            try{$count=$stream.Read($buffer,0,$buffer.Length)}catch [IO.IOException]{$count=0}
            if($count -gt 0){throw 'A default installation exposed an SSH banner.'}
            $secure.sshBanners+=,'CLOSED'
        }finally{$tcp.Dispose()}
    }
    function Secure-Login {
        $script:secureSession=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -ContentType application/json -Body '{"username":"Elysium","password":"abc123"}' -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort"} -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200 -or !($response.Content|ConvertFrom-Json).authenticated){throw 'Default-off image login failed.'}
        $identity=$response.Content|ConvertFrom-Json
        $script:secureCsrf=$identity.csrfToken
        $script:secureCapabilities=$identity.capabilities
    }
    function Secure-Status {
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/status" -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200){throw 'Secure image status could not be read.'}
        $response.Content|ConvertFrom-Json
    }
    function Secure-Gateway {
        $dns=Client 'nslookup -type=A elysium-fixture.example.org 10.0.11.11'
        $nonce=[Guid]::NewGuid().ToString('N')
        $echo=Client "wget -T 3 -q -O - 'http://elysium-fixture.example.org:18080/cgi-bin/echo?$nonce'"|ConvertFrom-Json
        if($dns -notmatch '198\.18\.0\.10' -or $echo.nonce -cne $nonce -or $echo.peer -notmatch '^10\.70\.1\.1[0-9]{2}$'){throw 'Secure image did not route the wired client.'}
        $secure.gateways+=,@{dns=$dns;echo=$echo}
    }
    Assert-SshClosed
    $secure.health=(Http '/healthz').Content|ConvertFrom-Json
    $secure.pageStatus=(Http '/').StatusCode
    if($ValidateOfflineFirstBoot){
        $wiredSetup=Client 'wget -T 3 -q -O - http://10.0.11.11/api/v1/auth/setup'|ConvertFrom-Json
        if(!$wiredSetup.setupRequired){throw 'The wired client could not observe initial setup with WAN disconnected.'}
    }
    $setup=Http '/api/v1/auth/setup'
    if(!($setup.Content|ConvertFrom-Json).setupRequired){throw 'Secure factory already had credentials.'}
    $secure.shortPassword=(Http '/api/v1/auth/setup' 'POST' '{"password":"abcde","confirmation":"abcde"}').StatusCode
    if($ValidateOfflineFirstBoot){
        # Send a browser-style JSON request and check the status on the wire.
        $body='{"password":"abc123","confirmation":"abc123"}'
        $nl=[string][char]13+[char]10
        $headers=@('POST /api/v1/auth/setup HTTP/1.1','Host: 10.0.11.11','Origin: http://10.0.11.11','Connection: close','Content-Type: application/json',("Content-Length: "+$body.Length))
        $request=($headers -join $nl)+$nl+$nl+$body
        $wire=([Text.Encoding]::ASCII.GetBytes($request)|ForEach-Object {'\0'+[Convert]::ToString($_,8).PadLeft(3,'0')}) -join ''
        $wiredReply=Client "(printf %b '$wire'; sleep 3) | nc 10.0.11.11 80"
        if($wiredReply -notmatch '^HTTP/1\.[01] 201 ' -or $wiredReply -notmatch '"setupRequired":false'){
            $status=($wiredReply -split '\r?\n')[0]
            throw "The wired first password submission failed. HTTP response: $status"
        }
        $secure.wiredPasswordSubmitted=$true
    }else{
        $secure.created=(Http '/api/v1/auth/setup' 'POST' '{"password":"abc123","confirmation":"abc123"}').StatusCode
    }
    $passwordCreated = if($ValidateOfflineFirstBoot){$secure.wiredPasswordSubmitted}else{$secure.created -eq 201}
    if($secure.shortPassword -ne 400 -or !$passwordCreated -or $secure.pageStatus -ne 200){throw 'Secure factory setup differs from the product contract.'}
    Secure-Login
    if($ValidateOfflineFirstBoot){
        $null=Client 'wget -T 3 -q -O /dev/null http://10.0.11.11/'
        $facts.offlineFirstBoot=@{wiredPage=$true;wiredSetupRequired=$wiredSetup.setupRequired;wiredPasswordSubmitted=$secure.wiredPasswordSubmitted;wanDisconnected=$facts.wanDisconnectedBeforeWiredSetup}
        $outage=Client "if wget -T 2 -q -O /dev/null 'http://198.18.0.10:18080/cgi-bin/echo?outage' >/dev/null 2>&1; then echo UNEXPECTED_SUCCESS; else echo EXPECTED_OUTAGE; fi"
        if($outage -cne 'EXPECTED_OUTAGE'){throw "The offline WAN probe returned an unexpected result: $outage"}
        $facts.offlineFirstBoot.wanUnreachable=$true
        $timer=[Diagnostics.Stopwatch]::StartNew()
        ManagementLink $true 'wan-adapter'
        $deadline=(Get-Date).AddSeconds(45)
        do {
            try{Secure-Gateway;$facts.offlineFirstBoot.wanRestored=$true;break}catch{Start-Sleep -Milliseconds 500}
        }while((Get-Date) -lt $deadline)
        if(!$facts.offlineFirstBoot.wanRestored){throw 'Wired DNS/NAT did not become available after connecting WAN.'}
        $facts.offlineFirstBoot.wanRestoredMilliseconds=$timer.ElapsedMilliseconds
    }
    if($ValidateLegacyContainerCapability){
        $secure.legacyCapabilitiesBefore=@($script:secureCapabilities)
        if('containers.write' -cin $secure.legacyCapabilitiesBefore){throw 'The baseline does not represent a legacy account.'}
    }
    if($ValidateConsoleSafeBoot){$facts.consoleSafeBoot.first=Read-ImageConsoleBootMode 'safe'}
    if($ValidateManagementRestart){Test-ImageManagementRestart 'enter-safe'}
    if($ValidateConfigurationBackupApi){Test-ImageConfigurationBackupApi}
    if($ValidateStorageUpload){Test-ImageStorageUpload}
    if($ValidateLargeFiles){Test-ImageLargeFiles}
    if($ValidateStorageRecycle){Test-ImageStorageRecycle}
    if($ValidateStoragePage){Test-ImageStoragePage}
    if($ValidateUploadSpace -and !$ValidateUploadSpaceAfterUpdate){Test-ImageUploadSpace}
    if($ValidateStorageUsage){Test-ImageStorageUsage 'initial'}
    if($ValidateStorageFilesystem){Test-ImageStorageFilesystem 'initial'}
    if($ValidateStorageExternal){Test-ImageStorageExternal 'initial'}
    if($ValidateStorageExternalDownload){Test-ImageStorageExternalDownload 'initial'}
    if($ValidateStorageImport){Test-ImageStorageImport 'initial'}
    if($ValidateStorageDisks){Test-ImageStorageDisks 'initial'}
    if($ValidateUploadReserve){Test-ImageUploadReserve 'initial'}
    if($ValidateStorageRange){Test-ImageStorageRange}
    $secure.before=Secure-Status
    Secure-Gateway
    # No SSH or fixture key is used. Credentials and configuration are already synced by setup.
    ManagementLink $false
    $tcp=[Net.Sockets.TcpClient]::new('127.0.0.1',$qmpPort)
    try{
        $stream=$tcp.GetStream();$stream.ReadTimeout=5000
        $reader=[IO.StreamReader]::new($stream)
        $writer=[IO.StreamWriter]::new($stream);$writer.AutoFlush=$true
        $null=$reader.ReadLine()
        foreach($request in @(@{execute='qmp_capabilities';id='cap'},@{execute='system_reset';id='reset'})){
            $writer.WriteLine(($request|ConvertTo-Json -Compress))
            do{$reply=$reader.ReadLine()|ConvertFrom-Json}while($reply.id -cne $request.id)
            if($reply.error){throw 'Secure image reset failed.'}
        }
    }finally{$tcp.Dispose()}
    try{$secure.afterResetHealth=WiredHealth $true}finally{ManagementLink $true}
    Assert-SshClosed
    if(((Http '/api/v1/auth/setup').Content|ConvertFrom-Json).setupRequired){throw 'Secure image credentials did not survive reset.'}
    Secure-Login
    if($ValidateConsoleSafeBoot){$facts.consoleSafeBoot.second=Read-ImageConsoleBootMode 'normal'}
    if($ValidateConfigurationBackupApi){Test-ImageConfigurationBackupApi -AfterReset}
    if($ValidateStorageUpload){Test-ImageStorageUpload -AfterRestart}
    if($ValidateStorageDirectories){Test-ImageStorageDirectories -AfterRestart}
    if($ValidateStorageMove){Test-ImageStorageMove -AfterRestart}
    if($ValidateStorageRecycle){Test-ImageStorageRecycle -AfterRestart}
    if($ValidateLargeFiles){Test-ImageLargeFiles -AfterRestart}
    if($ValidateStoragePage){Test-ImageStoragePage -AfterRestart}
    if($ValidateUploadSpace -and !$ValidateUploadSpaceAfterUpdate){Test-ImageUploadSpace -AfterRestart}
    if($ValidateStorageUsage){Test-ImageStorageUsage 'restart'}
    if($ValidateStorageFilesystem){Test-ImageStorageFilesystem 'restart'}
    if($ValidateStorageExternal){Test-ImageStorageExternal 'restart'}
    if($ValidateStorageExternalDownload){Test-ImageStorageExternalDownload 'restart'}
    if($ValidateStorageImport){Test-ImageStorageImport 'restart'}
    if($ValidateStorageDisks){Test-ImageStorageDisks 'restart'}
    if($ValidateUploadReserve){Test-ImageUploadReserve 'restart'}
    if($ValidateStorageRange){Test-ImageStorageRange -AfterRestart}
    $secure.after=Secure-Status
    if($secure.before.current.version -cne $manifest.package.version -or $secure.before.current.slot -cne 'A' -or $secure.after.current.version -cne $secure.before.current.version -or $secure.after.current.slot -cne 'A'){throw 'Secure image installed identity changed.'}
    Secure-Gateway
    if($ValidateConfigurationRestoreApi){Test-ImageConfigurationRestoreApi;$secure.status='PASS';return}
    if($SecureUpdateManifest){
        $signedPath=(Resolve-Path -LiteralPath $SecureUpdateManifest).ProviderPath
        $signed=Get-Content -LiteralPath $signedPath -Raw|ConvertFrom-Json
        $bundle=Join-Path (Split-Path -Parent $signedPath) $signed.bundle.filename
        if((Digest $bundle) -cne $signed.bundle.sha256 -or $signed.manifest.configurationSchema -ne 2){throw 'Secure upgrade input differs.'}
        function Secure-Task([string]$Action){
            $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/task" -Method POST -ContentType application/json -Body (@{action=$Action;manifestSha256=$signed.manifestSha256}|ConvertTo-Json -Compress) -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
            if($response.StatusCode -ne 202){throw ('Secure update action was not admitted: '+$response.Content)}
            ($response.Content|ConvertFrom-Json).task
        }
        function Wait-SecureTask($Admission){
            $end=(Get-Date).AddSeconds(120)
            do{
                $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/task" -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
                $task=($response.Content|ConvertFrom-Json).task
                if($response.StatusCode -ne 200 -or $task.id -cne $Admission.id){throw 'Secure task identity changed.'}
                if($task.state -eq 'succeeded'){return $task}
                if($task.state -eq 'failed'){throw 'Secure update action failed.'}
                Start-Sleep -Milliseconds 500
            }while((Get-Date) -lt $end)
            throw 'Secure update action observation timed out.'
        }
        $upload=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/update/upload" -Method POST -ContentType application/octet-stream -InFile $bundle -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 360
        if($upload.StatusCode -ne 201){throw ('Secure image upload failed: '+$upload.Content)}
        $secure.upload=$upload.Content|ConvertFrom-Json
        $secure.prepared=Wait-SecureTask (Secure-Task 'prepare')
        if($ValidateManagementRestart){Test-ImageManagementRestart 'reject-prepared'}
        $secure.scheduled=Wait-SecureTask (Secure-Task 'schedule')
        if($ValidateManagementRestart){Test-ImageManagementRestart 'reject-scheduled'}
        $secure.restart=Secure-Task 'restart'
        ManagementLink $false
        try{$secure.afterUpdateHealth=WiredHealth $true}finally{ManagementLink $true}
        Assert-SshClosed
        Secure-Login
        if($ValidateLegacyContainerCapability){
            $secure.legacyCapabilitiesAfter=@($script:secureCapabilities)
            if(($secure.legacyCapabilitiesBefore -join ',') -cne ($secure.legacyCapabilitiesAfter -join ',')){throw 'Upgrade changed the legacy account capabilities.'}
            $denied=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/containers/engine" -Method PUT -ContentType application/json -Body '{"enabled":true}' -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
            $secure.legacyControl=@{status=[int]$denied.StatusCode;requiredCapability=($denied.Content|ConvertFrom-Json).requiredCapability}
            if($secure.legacyControl.status -ne 403 -or $secure.legacyControl.requiredCapability -cne 'containers.write'){throw 'Legacy account obtained container control without the capability.'}
        }
        $end=(Get-Date).AddSeconds(65)
        do{$secure.confirmed=Secure-Status;if($secure.confirmed.phase -ceq 'confirmed'){break};Start-Sleep -Milliseconds 500}while((Get-Date) -lt $end)
        if($secure.confirmed.phase -cne 'confirmed' -or $secure.confirmed.current.slot -cne 'B' -or $secure.confirmed.current.version -cne $signed.manifest.version -or $secure.confirmed.current.releaseCounter -cne [string]$signed.manifest.releaseCounter){throw 'Default-off image did not confirm its upgrade.'}
        if($ValidateStorageUpload){Test-ImageStorageUpload -AfterRestart}
    if($ValidateStorageDirectories){Test-ImageStorageDirectories -AfterRestart}
    if($ValidateStorageMove){Test-ImageStorageMove -AfterRestart}
        if($ValidateStorageRecycle){Test-ImageStorageRecycle -AfterRestart -RestoreAfterUpgrade}
        if($ValidateStorageRemoval){Test-ImageStorageRemoval}
        if($ValidateLargeFiles){Test-ImageLargeFiles -AfterRestart}
    if($ValidateStoragePage){Test-ImageStoragePage -AfterRestart}
    if($ValidateUploadSpace){
            if($ValidateUploadSpaceAfterUpdate){Test-ImageUploadSpace;$facts.uploadSpace.status='PASS'}else{Test-ImageUploadSpace -AfterRestart}
        }
        Secure-Gateway
        if($ValidateManagementRestart){Test-ImageManagementRestart 'restore-normal'}
        if($ValidateConsoleSafeBoot){Test-ImageConsoleSafeBootAfterUpgrade}
        if($ValidateStorageUsage){Test-ImageStorageUsage 'upgrade'}
        if($ValidateStorageFilesystem){Test-ImageStorageFilesystem 'upgrade'}
        if($ValidateStorageExternal){Test-ImageStorageExternal 'upgrade'}
        if($ValidateStorageExternalDownload){Test-ImageStorageExternalDownload 'upgrade'}
    if($ValidateStorageImport){Test-ImageStorageImport 'upgrade'}
        if($ValidateStorageDisks){Test-ImageStorageDisks 'upgrade'}
        if($ValidateUploadReserve){Test-ImageUploadReserve 'upgrade'}
        if($ValidateStorageRange){Test-ImageStorageRange -AfterRestart}
        if((Digest $bundle) -cne $signed.bundle.sha256){throw 'Secure first-boot validation changed its bundle input.'}
    }
    $secure.status='PASS'
}
