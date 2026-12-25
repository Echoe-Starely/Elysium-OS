function Test-ImageBootDiagnostics {
    $facts.bootDiagnostics=[ordered]@{status='RUNNING'}
    $proof=$facts.bootDiagnostics
    $uri="http://127.0.0.1:$httpPort/api/v1/system/boot/diagnostics"
    function Get-BootDiagnostics {
        $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $login=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/auth/login" -Method POST -WebSession $session -ContentType application/json -Headers @{Origin="http://127.0.0.1:$httpPort"} -Body '{"username":"Elysium","password":"abc123"}' -SkipHttpErrorCheck -TimeoutSec 10
        if($login.StatusCode -ne 200){throw 'Diagnostic login failed.'}
        $response=Invoke-WebRequest -Uri $uri -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 200 -or $response.Content -match 'bootId|/mnt/|/etc/'){throw 'Diagnostic observation failed or exposed private fields.'}
        $response.Content|ConvertFrom-Json
    }
    function Wait-DiagnosticReady {
        $end=(Get-Date).AddSeconds(45)
        do{
            try{$entry=Get-BootDiagnostics;if($entry.current.milestone -ceq 'managementReady'){return $entry}}catch{}
            Start-Sleep -Milliseconds 500
        }while((Get-Date) -lt $end)
        throw 'Boot did not record management readiness.'
    }
    $proof.anonymous=(Invoke-WebRequest -Uri $uri -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
    if($proof.anonymous -ne 401){throw 'Boot diagnostics admitted an unauthenticated request.'}
    $proof.first=Wait-DiagnosticReady
    if($null -ne $proof.first.previous -or $proof.first.current.slot -cne 'A' -or $proof.first.current.deadlineReached){throw 'Unexpected initial boot history.'}
    $proof.boot1=Guest 'cat /proc/sys/kernel/random/boot_id'
    $null=Guest 'set -eu; uci set elysiumd.main.enabled=0; uci commit elysiumd; sync'
    & ssh @sshArgs 'reboot' 2>$null|Out-Null
    $proof.boot2=Boot $proof.boot1
    $end=(Get-Date).AddSeconds(30)
    do{
        try{
            $state=Guest 'cat /mnt/elysium-data/boot-diagnostics/history.json'|ConvertFrom-Json
            if($state.current.bootId -ceq $proof.boot2 -and $state.current.milestone -ceq 'networkReady'){break}
        }catch{if((Get-Date) -ge $end){throw}}
        Start-Sleep -Milliseconds 250
    }while((Get-Date) -lt $end)
    if($state.current.bootId -cne $proof.boot2 -or $state.current.milestone -cne 'networkReady' -or $state.current.deadlineReached -or $state.previous.bootId -cne $proof.boot1){throw 'Interrupted boot did not reach and record network readiness.'}
    $proof.interrupted=$state.current
    $null=Guest 'set -eu; uci set elysiumd.main.enabled=1; uci commit elysiumd; sync'
    $tcp=[Net.Sockets.TcpClient]::new('127.0.0.1',$qmpPort)
    try{
        $stream=$tcp.GetStream();$stream.ReadTimeout=5000
        $reader=[IO.StreamReader]::new($stream)
        $writer=[IO.StreamWriter]::new($stream);$writer.AutoFlush=$true
        $null=$reader.ReadLine()
        foreach($request in @(@{execute='qmp_capabilities';id='cap'},@{execute='system_reset';id='reset'})){
            $writer.WriteLine(($request|ConvertTo-Json -Compress))
            do{$reply=$reader.ReadLine()|ConvertFrom-Json}while($reply.id -cne $request.id)
            if($reply.error){throw 'Isolated guest reset failed.'}
        }
    }finally{$tcp.Dispose()}
    $proof.boot3=Boot $proof.boot2
    $proof.recovered=Wait-DiagnosticReady
    if($proof.recovered.current.slot -cne 'A' -or $proof.recovered.previous.milestone -cne 'networkReady' -or $proof.recovered.previous.deadlineReached){throw 'The interrupted boot was not preserved as the previous record.'}
    $proof.historyReentered=Guest '/usr/sbin/elysiumd --system-boot-journal-start; sha256sum /mnt/elysium-data/boot-diagnostics/history.json'
    $proof.afterReentry=Get-BootDiagnostics
    if(($proof.afterReentry|ConvertTo-Json -Compress) -cne ($proof.recovered|ConvertTo-Json -Compress)){throw 'Observer reentry removed or regressed a completed record.'}
    $proof.gateway=Test-ImageGateway 'after-interrupted-boot'
    $proof.status='PASS'
}
