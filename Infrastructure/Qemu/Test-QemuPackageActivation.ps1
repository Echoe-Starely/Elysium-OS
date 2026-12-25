[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProbePath,
    [string]$RuntimePath
)

$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $root | Out-Null
$baseline = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'm0-n5105.json') -Raw | ConvertFrom-Json
$profile = Get-Content -LiteralPath (Join-Path $PSScriptRoot $baseline.profile) -Raw | ConvertFrom-Json
$artifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)
$image = (Resolve-Path -LiteralPath (Join-Path $root ".tmp/qemu/images/$($artifact.filename -replace '\.gz$', '')")).ProviderPath
$imageHash = (Get-FileHash -LiteralPath $image).Hash.ToLowerInvariant()
$probe = (Resolve-Path -LiteralPath $ProbePath).ProviderPath
$probeHash = (Get-FileHash -LiteralPath $probe).Hash.ToLowerInvariant()
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
$env:PATH = 'C:\Program Files\WSL;' + $env:PATH

$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try { $listener.Start(); $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port } finally { $listener.Stop() }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount 2 -EnableLocalManagement -ManagementHostPort $port
$case = Join-Path $root ('.tmp/qemu/evidence/package-activation-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
[IO.Directory]::CreateDirectory($case) | Out-Null
$disk = Join-Path $case 'activation.raw'
$guestRoot = '/root/elysium-activation-sample'
$guestProbe = "ELYSIUM_ACTIVATION_GUEST=disposable-qemu $guestRoot/probe"
$connection = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$case/known-hosts",'-o','LogLevel=ERROR','-o','ConnectTimeout=2')
$sshArgs = $connection + @('-p', [string]$port, 'root@127.0.0.1')
$scpArgs = @('-O') + $connection + @('-P', [string]$port)
$facts = [ordered]@{status='RUNNING'; phase='format'; probeSha256=$probeHash; baseBefore=$imageHash}
$vm = $null

function Guest([string]$Command) {
    $output = (& ssh @sshArgs $Command 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE) { throw "Guest command failed: $output" }
    $output
}

function Upload([string]$Local, [string]$Remote) {
    & scp @scpArgs $Local "root@127.0.0.1:$Remote"
    if ($LASTEXITCODE) { throw 'Guest upload failed' }
}

function Wait-Guest([string]$PreviousBoot = '') {
    $deadline = (Get-Date).AddSeconds(120)
    do {
        if ($vm.HasExited -or (Get-Date) -ge $deadline) { throw 'Isolated guest did not become ready' }
        $boot = ((& ssh @sshArgs 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
        if ($LASTEXITCODE -eq 0 -and $boot -match '^[a-f0-9-]{36}$' -and $boot -cne $PreviousBoot) { return $boot }
        Start-Sleep -Milliseconds 500
    } while ($true)
}

function Assert-Outcome($Result, [string]$Outcome, [string]$Release) {
    if ($Result.outcome -cne $Outcome -or $Result.active -cne $Release -or $Result.body -cne "ready $Release`n") {
        throw "Expected $Outcome on $Release"
    }
}

function Wait-BootRecovery {
    $deadline = (Get-Date).AddSeconds(75)
    do {
        if ($vm.HasExited -or (Get-Date) -ge $deadline) { throw 'OpenWrt did not publish the boot recovery result' }
        $outcome = ((& ssh @sshArgs "test -s $guestRoot/boot.json && cat $guestRoot/boot.json" 2>$null) -join "`n").Trim()
        if ($LASTEXITCODE -eq 0 -and $outcome) { return ($outcome | ConvertFrom-Json) }
        Start-Sleep -Milliseconds 500
    } while ($true)
}

try {
    $file = [IO.File]::Open($disk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $file.SetLength(64MB) } finally { $file.Dispose() }
    $linuxDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($disk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -or !$linuxDisk.StartsWith('/mnt/')) { throw 'Disposable disk is unavailable to WSL' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-activate $linuxDisk
    if ($LASTEXITCODE) { throw 'Could not format disposable disk' }
    $facts.phase = 'boot'
    $arguments = @('-name','Elysium-Package-Activation','-machine',$baseline.machine,'-m',[string]$baseline.memoryMiB,'-smp',[string]$baseline.cpus,
        '-drive',"if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
        '-drive',"file=$image,format=raw,if=virtio,snapshot=on",'-display','none','-monitor','none',
        '-serial',"file:$case/serial.log",'-drive',"file=$disk,format=raw,if=none,id=activation",
        '-device','virtio-blk-pci,drive=activation,serial=ely-activate') + @($topology.QemuArguments)
    $quoted = $arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }
    $vm = Start-Process -FilePath $runtime.Qemu -ArgumentList ($quoted -join ' ') -RedirectStandardError "$case/qemu-error.log" -WindowStyle Hidden -PassThru
    $facts.bootBefore = Wait-Guest
    $facts.phase = 'provision'
    $release = Guest '. /etc/openwrt_release; printf %s "$DISTRIB_RELEASE"'
    if ($release -cne $profile.buildBaseline.release) { throw 'Unexpected OpenWrt release' }

    $mountScript = @'
for entry in /sys/block/vd*; do
    if [ "$(cat "$entry/serial" 2>/dev/null)" = ely-activate ] && [ "$(cat "$entry/size")" = 131072 ]; then
        mkdir -p /root/elysium-activation-sample || return 1
        mount -t ext4 -o nosuid,nodev "/dev/${entry##*/}" /root/elysium-activation-sample || return 1
        chmod 700 /root/elysium-activation-sample || return 1
        return 0
    fi
done
return 1
'@
    $service = @'
#!/bin/sh /etc/rc.common
USE_PROCD=1
start_service() {
    case "$ELYSIUM_SAMPLE_RELEASE" in v1|v2|v3|bad) ;; *) return 1 ;; esac
    procd_open_instance
    procd_set_param command /root/elysium-activation-sample/probe serve "$ELYSIUM_SAMPLE_RELEASE"
    procd_set_param env ELYSIUM_ACTIVATION_GUEST=disposable-qemu
    procd_close_instance
}
'@
    $recovery = "#!/bin/sh /etc/rc.common`nSTART=96`nmount_sample() {`n$mountScript`n}`n" + @'
start() {
    mount_sample || return 1
    ELYSIUM_ACTIVATION_GUEST=disposable-qemu /root/elysium-activation-sample/probe boot > /root/elysium-activation-sample/boot.json 2> /root/elysium-activation-sample/boot-error.log
}
'@
    foreach ($fixture in @(@('sample-service', $service), @('sample-recovery', $recovery))) {
        $file = Join-Path $case $fixture[0]
        [IO.File]::WriteAllText($file, ($fixture[1].Replace("`r`n", "`n") + "`n"))
        Upload $file "/tmp/$($fixture[0])"
    }
    $null = Guest ("set -eu`nmount_sample() {`n$mountScript`n}`nmount_sample`n" + @'
cp /tmp/sample-service /etc/init.d/elysium-activation-sample
cp /tmp/sample-recovery /etc/init.d/elysium-activation-recovery
chmod 755 /etc/init.d/elysium-activation-sample /etc/init.d/elysium-activation-recovery
/etc/init.d/elysium-activation-recovery enable
cd /root/elysium-activation-sample
mkdir -m 700 state v1 v2 v3 bad
printf 'ready v1\n' > v1/health.txt
printf 'ready v2\n' > v2/health.txt
printf 'ready v3\n' > v3/health.txt
printf 'maintenance\n' > bad/health.txt
chmod 400 */health.txt
'@ -replace "`r`n", "`n")
    Upload $probe "$guestRoot/probe"
    $uploaded = Guest "chmod 700 $guestRoot/probe; sha256sum $guestRoot/probe | cut -d' ' -f1"
    if ($uploaded -cne $probeHash) { throw 'Uploaded probe digest differs' }
    $facts.payloadsBefore = Guest "cd $guestRoot && sha256sum */health.txt"
    $facts.phase = 'health-check-and-rollback'
    $facts.initial = Guest "$guestProbe initialize" | ConvertFrom-Json
    Assert-Outcome $facts.initial 'initialized' 'v1'
    $facts.activated = Guest "$guestProbe switch v2" | ConvertFrom-Json
    Assert-Outcome $facts.activated 'activated' 'v2'
    $facts.rolledBack = Guest "$guestProbe switch bad" | ConvertFrom-Json
    Assert-Outcome $facts.rolledBack 'rolledBack' 'v2'
    $facts.phase = 'interrupted-switch'
    $null = Guest "cd $guestRoot && $guestProbe interrupt v3 </dev/null > interrupted.log 2>&1 &"
    $null = Guest 'cd /root/elysium-activation-sample; for i in $(seq 1 15); do test -e before-commit && break; sleep 1; done; test -e before-commit'
    $facts.interrupted = Guest "cat $guestRoot/state/activation.json" | ConvertFrom-Json
    if ($facts.interrupted.active -cne 'v2' -or $facts.interrupted.pending -cne 'v3') { throw 'Interrupted switch is not durable' }
    $facts.phase = 'reboot-recovery'
    & ssh @sshArgs 'reboot' 2>$null | Out-Null
    $facts.bootAfter = Wait-Guest $facts.bootBefore
    $facts.recovered = Wait-BootRecovery
    Assert-Outcome $facts.recovered 'recovered' 'v2'
    $facts.responseAfterBoot = Guest 'printf "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" | nc 127.0.0.1 19191'
    if ($facts.responseAfterBoot -notmatch '^HTTP/1\.1 200 OK\r?\n' -or $facts.responseAfterBoot -notmatch '\r?\n\r?\nready v2$') { throw 'Unexpected live response after reboot' }
    $facts.final = Guest "cat $guestRoot/state/activation.json" | ConvertFrom-Json
    if ($facts.final.active -cne 'v2' -or $null -ne $facts.final.pending) { throw 'Recovery did not finalize the original release' }
    $facts.payloadsAfter = Guest "cd $guestRoot && sha256sum */health.txt"
    if ($facts.payloadsBefore -cne $facts.payloadsAfter) { throw 'Release payloads changed during switching' }
    $facts.status = 'PASS'
    $facts.phase = 'complete'
} catch {
    $facts.status = 'FAILED'
    $facts.error = ($_ | Out-String)
} finally {
    if ($vm -and !$vm.HasExited) { $vm.Kill(); $vm.WaitForExit() }
    $facts.baseAfter = (Get-FileHash -LiteralPath $image).Hash.ToLowerInvariant()
    if ($facts.baseBefore -cne $facts.baseAfter) { $facts.status = 'FAILED'; $facts.error = 'Base image changed' }
    $facts | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath "$case/result.json" -Encoding utf8NoBOM
    Write-Output $case
}
if ($facts.status -ne 'PASS') { throw $facts.error }
