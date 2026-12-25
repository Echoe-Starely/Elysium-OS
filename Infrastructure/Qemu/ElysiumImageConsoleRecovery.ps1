function Select-ImageConsoleSafeBoot([int]$SerialPort,[scriptblock]$Restart){
    $deadline=[DateTime]::UtcNow.AddSeconds(60)
    $clientSocket=$null
    do{
        $attempt=[Net.Sockets.TcpClient]::new()
        try{$attempt.Connect('127.0.0.1',$SerialPort);$clientSocket=$attempt;break}
        catch{$attempt.Dispose();Start-Sleep -Milliseconds 100}
    }while([DateTime]::UtcNow -lt $deadline)
    if(!$clientSocket){throw 'The isolated boot console did not open.'}
    try{
        $stream=$clientSocket.GetStream()
        $stream.ReadTimeout=1000
        $buffer=[byte[]]::new(8192)
        # Discard output queued before the explicitly requested reboot.
        if($Restart){
            while($stream.DataAvailable){$null=$stream.Read($buffer,0,$buffer.Length)}
            & $Restart
        }
        $terminal=''
        $sent=$false
        $sawRestart=!$Restart
        do{
            try{$count=$stream.Read($buffer,0,$buffer.Length)}catch [IO.IOException]{continue}
            if($count -eq 0){throw 'The isolated boot console closed.'}
            $terminal+=[Text.Encoding]::ASCII.GetString($buffer,0,$count)
            if(!$sawRestart -and $terminal.Contains('reboot: Restarting system')){
                $sawRestart=$true
                $terminal=$terminal.Substring($terminal.IndexOf('reboot: Restarting system'))
            }
            if(!$sent -and $sawRestart -and $terminal.Contains('Elysium OS Safe boot (confirmed slot)') -and $terminal.Contains('The highlighted entry will be executed automatically')){
                Start-Sleep -Milliseconds 50
                $stream.WriteByte([byte][char]'s')
                $stream.Flush()
                $sent=$true
            }
            $kernel=[regex]::Match($terminal,'Kernel command line: ([^\r\n]+)\r?\n')
            if($kernel.Success){
                if(!$sent -or $kernel.Groups[1].Value -notmatch '(?:^| )elysium.boot=safe(?: |$)'){throw 'The physical menu key did not select the safe kernel command line.'}
                return @{menuObserved=$true;key='s'}
            }
            if($terminal.Length -gt 32768){$terminal=$terminal.Substring($terminal.Length-8192)}
        }while([DateTime]::UtcNow -lt $deadline)
        throw 'The isolated boot console did not enter the selected safe kernel.'
    }finally{$clientSocket.Dispose()}
}

function Read-ImageConsoleBootMode([string]$Want){
    $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/boot" -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
    if($response.StatusCode -ne 200){throw 'Console recovery boot mode was unavailable.'}
    $mode=$response.Content|ConvertFrom-Json
    if($mode.currentMode -cne $Want -or $mode.nextMode -cne 'normal' -or $mode.optionalContainersSuppressed -cne ($Want -ceq 'safe') -or $mode.restartRequired -cne ($Want -ceq 'safe') -or $null -ne $mode.issue){throw 'Physical safe boot changed the persistent next mode or did not suppress optional workloads.'}
    $mode
}

function Test-ImageConsoleSafeBootAfterUpgrade {
    $proof=$facts.consoleSafeBoot
    $proof.beforeSecondSelection=Read-ImageConsoleBootMode 'normal'
    function Invoke-ConsoleRestart {
        $response=Invoke-WebRequest -Uri "http://127.0.0.1:$httpPort/api/v1/system/restart" -Method POST -ContentType application/json -Body '{}' -WebSession $script:secureSession -Headers @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf} -SkipHttpErrorCheck -TimeoutSec 10
        if($response.StatusCode -ne 202){throw 'Console recovery restart was not accepted.'}
    }
    try{
        $proof.secondSelection=Select-ImageConsoleSafeBoot $serialPort {Invoke-ConsoleRestart;ManagementLink $false}
        $null=WiredHealth $true
    }finally{ManagementLink $true}
    Secure-Login
    Assert-SshClosed
    $proof.safeAfterUpgrade=Read-ImageConsoleBootMode 'safe'
    $proof.safeSlot=(Secure-Status).current.slot
    if($proof.safeSlot -cne 'B'){throw 'Console safe boot did not use the last confirmed slot.'}
    Secure-Gateway
    Invoke-ConsoleRestart
    ManagementLink $false
    try{$null=WiredHealth $true}finally{ManagementLink $true}
    Secure-Login
    Assert-SshClosed
    $proof.finalNormal=Read-ImageConsoleBootMode 'normal'
    $proof.finalSlot=(Secure-Status).current.slot
    if($proof.finalSlot -cne $proof.safeSlot){throw 'Normal startup after console recovery changed slots.'}
    Secure-Gateway
    $kernelLines=Select-String -LiteralPath (Join-Path $case 'router-serial.log') -Pattern 'Kernel command line: .*elysium.boot=safe'
    $proof.consoleKernelSelections=@($kernelLines|ForEach-Object {$_.Line})
    if($proof.consoleKernelSelections.Count -ne 2 -or $proof.consoleKernelSelections[0] -notmatch 'elysium.slot=A' -or $proof.consoleKernelSelections[1] -notmatch 'elysium.slot=B'){throw 'The serial boot log differs from the two physical selections.'}
    $proof.status='PASS'
}
