[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ProductPath,
    [Parameter(Mandatory)][string]$ProbePath,
    [string]$RuntimePath,
    [switch]$InterruptBeforeCommit,
    [switch]$RestartCommittedRelease,
    [switch]$CheckReleaseApi,
    [switch]$CommitApkRecords,
    [switch]$FinalizeTransactions,
    [switch]$FailCandidateHealth,
    [switch]$DispatchTask,
    [switch]$DispatchQueue,
    [switch]$CheckTaskApi,
    [switch]$NativeManaged,
    [switch]$SubmitNativeHttp,
    [switch]$CheckExecutionCapabilities,
    [switch]$CheckTaskList,
    [string]$OrdinaryFileFixtureDirectory,
    [switch]$CheckBoundFileRecovery,
    [switch]$RestartBeforeBoundFileRecovery,
    [switch]$CheckJointFileRecovery,
    [switch]$CheckActiveFileRecovery,
    [switch]$CheckActiveJointFileRecovery,
    [switch]$CheckBusinessHealth,
    [switch]$FailBusinessHealth,
    [switch]$FinalizeFileTransaction,
    [switch]$InterruptFileCommit,
    [switch]$RestartBootFileRecovery,
    [switch]$BootFileRollback,
    [string]$NativeModuleProductManifest,
    [string]$OrdinaryConsumerDirectory
)

$ErrorActionPreference = 'Stop'
if ($CheckBusinessHealth -and (!$CheckActiveJointFileRecovery -or !$OrdinaryConsumerDirectory)) { throw 'Business health requires active joint recovery and its native consumer.' }
if ($FailBusinessHealth -and !$CheckBusinessHealth) { throw 'Business failure requires the business consumer mode.' }
if ($FinalizeFileTransaction -and !$CheckBusinessHealth) { throw 'File finalization requires the business consumer.' }
if ($InterruptFileCommit -and (!$FinalizeFileTransaction -or $FailBusinessHealth)) { throw 'Commit interruption requires successful file finalization.' }
if ($RestartBootFileRecovery -and (!$CheckBusinessHealth -or $FinalizeFileTransaction -or $FailBusinessHealth)) { throw 'Boot file recovery requires its isolated active business mode.' }
if ($BootFileRollback -and !$RestartBootFileRecovery) { throw 'Boot rollback requires the ordinary file restart.' }
if ($NativeModuleProductManifest -and (!$OrdinaryFileFixtureDirectory -or $CheckBoundFileRecovery -or $CheckBusinessHealth)) { throw 'Installed module recovery requires its own ordinary fixture and mode.' }
if ($CheckActiveJointFileRecovery -and !$CheckActiveFileRecovery) { throw 'Active joint recovery requires the actual system file recovery mode.' }
if ($CheckActiveFileRecovery -and (!$CheckBoundFileRecovery -or $CheckJointFileRecovery -or $RestartBeforeBoundFileRecovery)) { throw 'Active file recovery requires its independent same-kernel bound recovery run.' }
if ($CheckJointFileRecovery -and !$CheckBoundFileRecovery) { throw 'Joint file recovery requires the original transaction recovery mode.' }
if ($RestartBeforeBoundFileRecovery -and !$CheckBoundFileRecovery) { throw 'The restart requires bound file recovery mode.' }
if ($CheckBoundFileRecovery -and !$OrdinaryFileFixtureDirectory) { throw 'Bound file recovery requires the ordinary file fixture.' }
if ($OrdinaryFileFixtureDirectory -and ($InterruptBeforeCommit -or $RestartCommittedRelease -or $CheckReleaseApi -or $CommitApkRecords -or $FinalizeTransactions -or $FailCandidateHealth -or $DispatchTask -or $DispatchQueue -or $CheckTaskApi -or $NativeManaged -or $SubmitNativeHttp -or $CheckExecutionCapabilities -or $CheckTaskList)) {
    throw 'The ordinary file test uses a separate disposable guest run.'
}
if ($InterruptBeforeCommit -and $RestartCommittedRelease) { throw 'Select one restart window per isolated run.' }
if ($FinalizeTransactions -and !$CommitApkRecords) { throw 'Transaction finalization requires joint APK accounting.' }
if ($DispatchTask -and !$FinalizeTransactions) { throw 'Shared task activation requires transaction finalization.' }
if ($DispatchQueue -and !$FinalizeTransactions) { throw 'Queued task activation requires transaction finalization.' }
if ($CheckTaskApi -and (!$DispatchQueue -or !$InterruptBeforeCommit -or !$CheckReleaseApi)) { throw 'Task API continuity requires queued interruption and authenticated boot verification.' }
if ($NativeManaged -and (!$CommitApkRecords -or !$FinalizeTransactions -or !($RestartCommittedRelease -or $InterruptBeforeCommit) -or !$CheckReleaseApi -or $DispatchTask -or $DispatchQueue)) {
    throw 'Native managed verification requires joint accounting, finalization and authenticated committed reboot.'
}
if ($FailCandidateHealth -and (!$FinalizeTransactions -or $InterruptBeforeCommit -or $RestartCommittedRelease)) { throw 'Health failure requires one isolated finalized rollback.' }
if ($SubmitNativeHttp -and (!$NativeManaged -or !$RestartCommittedRelease)) { throw 'HTTP submission requires native managed upgrade and committed reboot.' }
if ($CheckExecutionCapabilities -and !$SubmitNativeHttp) { throw 'Capability verification requires native HTTP submission.' }
if ($CheckTaskList -and !$SubmitNativeHttp) { throw 'Task discovery verification requires native HTTP submission.' }
$wantsReboot = $InterruptBeforeCommit -or $RestartCommittedRelease
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $root | Out-Null
if (Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue) { throw 'A QEMU process is already running.' }
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
$env:PATH = 'C:\Program Files\WSL;' + $env:PATH
$image = (Resolve-Path -LiteralPath (Join-Path $root '.tmp/qemu/images/openwrt-25.12.5-x86-64-generic-ext4-combined-efi.img')).ProviderPath
$product = (Resolve-Path -LiteralPath $ProductPath).ProviderPath
$probe = (Resolve-Path -LiteralPath $ProbePath).ProviderPath
$catalog = Get-Content -LiteralPath (Join-Path $root 'platform/openwrt/profiles/multi-uplink-artifacts.json') -Raw | ConvertFrom-Json
$payloads = Get-Content -LiteralPath (Join-Path $root 'platform/openwrt/profiles/multi-uplink-payload-catalog.json') -Raw | ConvertFrom-Json
$inputs = Join-Path $root '.tmp/openwrt-dependencies/multi-uplink'
$fixture = $null
$nativeProduct = $null
if ($NativeModuleProductManifest) {
    $NativeModuleProductManifest = (Resolve-Path -LiteralPath $NativeModuleProductManifest).ProviderPath
    $nativeProduct = Get-Content -LiteralPath $NativeModuleProductManifest -Raw | ConvertFrom-Json
    if (!$nativeProduct.testOnly -or $nativeProduct.package.name -cne 'elysiumd' -or
        $nativeProduct.package.filename -cnotmatch '^elysiumd-0\.1\.0-r[0-9]+\.apk$' -or
        $nativeProduct.package.sha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $nativeProduct.currentSource.candidateSha256 -cnotmatch '^[0-9a-f]{64}$') { throw 'Invalid installed product fixture.' }
}
if ($OrdinaryFileFixtureDirectory) {
    $OrdinaryFileFixtureDirectory = (Resolve-Path -LiteralPath $OrdinaryFileFixtureDirectory).ProviderPath
    $fixture = Get-Content -LiteralPath (Join-Path $OrdinaryFileFixtureDirectory 'fixture.json') -Raw | ConvertFrom-Json -AsHashtable
    $fixturePackage = if ($nativeProduct) { 'rpcd-mod-ucode' } else { 'libnl-tiny1' }
    $fixtureVersion = if ($nativeProduct) { '2026.07.19~e37ed9d8' } else { '2025.12.02~40493a65' }
    if ($fixture.schemaVersion -ne 1 -or $fixture.package -cne $fixturePackage -or
        $fixture.oldVersion -cne "$fixtureVersion-r0" -or $fixture.newVersion -cne "$fixtureVersion-r1" -or
        $fixture.oldPackage -cne "$fixturePackage-$fixtureVersion-r0.apk" -or
        $fixture.publicKey -cne 'elysium-ordinary-fixture.rsa.pub' -or $fixture.index -cne 'packages.adb' -or
        $fixture.privateSigningKeyRetained -ne $false -or $fixture.oldLibrarySha256 -cnotmatch '^[0-9a-f]{64}$' -or
        $fixture.newLibrarySha256 -cnotmatch '^[0-9a-f]{64}$' -or $fixture.oldLibrarySha256 -ceq $fixture.newLibrarySha256) {
        throw 'Invalid disposable old package fixture.'
    }
    $official = @($catalog.artifacts | Where-Object { $_.name -ceq $fixture.package -and $_.version -ceq $fixture.newVersion })
    if ($official.Count -ne 1 -or $official[0].sha256 -cne $fixture.officialArtifactSha256) { throw 'The fixture does not match the official frozen artifact.' }
    $official = $official[0]
}
$upgrade = @($catalog.artifacts | Where-Object name -in @('rpcd','rpcd-mod-ucode'))
if ($upgrade.Count -ne 2) { throw 'Expected exactly the two frozen rpcd upgrade artifacts.' }
$signedRpcd = $upgrade | Where-Object name -ceq 'rpcd'
$signedModule = $upgrade | Where-Object name -ceq 'rpcd-mod-ucode'
$payload = ($payloads.packages | Where-Object artifactSha256 -ceq $signedRpcd.sha256).files | Where-Object path -ceq 'sbin/rpcd'
$module = ($payloads.packages | Where-Object artifactSha256 -ceq $signedModule.sha256).files | Where-Object path -ceq 'usr/lib/rpcd/ucode.so'
$release = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::ASCII.GetBytes($signedRpcd.sha256 + $signedModule.sha256))).ToLowerInvariant()
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try { $listener.Start(); $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port } finally { $listener.Stop() }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount 2 -EnableLocalManagement -ManagementHostPort $port
$casePrefix = if ($nativeProduct) { 'native-module-boot-recovery' } elseif ($FailBusinessHealth) { 'business-file-failure' } elseif ($CheckBusinessHealth) { 'business-file-recovery' } elseif ($CheckActiveJointFileRecovery) { 'active-joint-file-recovery' } elseif ($CheckActiveFileRecovery) { 'active-file-recovery' } elseif ($CheckJointFileRecovery) { 'joint-file-recovery' } elseif ($RestartBeforeBoundFileRecovery) { 'bound-file-reboot' } elseif ($CheckBoundFileRecovery) { 'bound-file-recovery' } elseif ($fixture) { 'ordinary-file-publication' } else { 'signed-rpcd-activation' }
$case = Join-Path $root ('.tmp/qemu/evidence/' + $casePrefix + '-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
$null = [IO.Directory]::CreateDirectory($case)
$disk = Join-Path $case 'workspace-service-tests.raw'
$connection = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$case/known-hosts",'-o','LogLevel=ERROR','-o','ConnectTimeout=2','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3')
$sshArgs = $connection + @('-p',[string]$port,'root@127.0.0.1')
$scpArgs = @('-O') + $connection + @('-P',[string]$port)
function Digest([string]$Path) { (Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant() }
function Guest([string]$Command) {
    $output = (& ssh @sshArgs $Command 2>&1 | Out-String).Trim()
    if ($LASTEXITCODE) { throw "Guest failed: $output" }
    $output
}
function Upload([string]$Local, [string]$Remote, [string]$Expected) {
    if ((Digest $Local) -cne $Expected) { throw "Input hash mismatch: $Local" }
    & scp @scpArgs $Local "root@127.0.0.1:$Remote"
    if ($LASTEXITCODE -or (Guest "sha256sum '$Remote' | cut -d' ' -f1") -cne $Expected) { throw "Upload failed: $Local" }
}
function Test-NativeModuleBoot {
    $facts.phase = 'install-native-module-product'
    $facts.fixture = $fixture
    $facts.nativeProduct = $nativeProduct
    $facts.stockKeySetBefore = Guest 'find /etc/apk/keys -type f -exec sha256sum {} \; | sort'
    $package = Join-Path (Split-Path -Parent $NativeModuleProductManifest) $nativeProduct.package.filename
    if ((Get-Item -LiteralPath $package).Length -ne $nativeProduct.package.bytes -or
        $facts.productSha256 -cne $nativeProduct.currentSource.candidateSha256) { throw 'The installed product package or runtime input differs.' }
    $bundle = Join-Path $case 'native-module-install-deps.tar'
    $built = & python (Join-Path $root 'tests/Build-NativeModuleInstallRepository.py') $bundle
    if ($LASTEXITCODE) { throw 'Offline dependency archive could not be prepared.' }
    $facts.nativeDependencyBundle = $built | ConvertFrom-Json
    Upload $bundle '/tmp/native-module-install-deps.tar' $facts.nativeDependencyBundle.sha256
    Upload $package '/tmp/native-module-product.apk' $nativeProduct.package.sha256
    $facts.nativeInstall = Guest @'
set -eu
mkdir -m 700 /tmp/native-module-repo
tar -xf /tmp/native-module-install-deps.tar -C /tmp/native-module-repo
set --
for index in /tmp/native-module-repo/*/packages.adb; do set -- "$@" --repository "$index"; done
apk --no-network --no-cache --repositories-file /dev/null "$@" add -- 'mwan3=2.12.0-r3' 'ddns-scripts=2.8.3-r5' 'ddns-scripts-services=2.8.3-r5' 'wireguard-tools=1.0.20250521-r1' 'kmod-wireguard=6.12.94-r1'
apk --no-network --no-cache --repositories-file /dev/null "$@" add -- 'rpcd=2026.07.19~e37ed9d8-r1' 'libucode20230711=2026.01.16~85922056-r2'
apk --no-network --no-cache --repositories-file /dev/null "$@" add --allow-untrusted /tmp/native-module-product.apk
test "$(uci -q get elysiumd.main.package_managed_rpcd_enabled)" = 0
test "$(ls -ld /etc/elysium/package-file-publications | awk '{print $1}')" = drwx------
test -x /etc/init.d/elysium-package-rpcd
/etc/init.d/rpcd stop
/etc/init.d/rpcd disable
/etc/init.d/mwan3 stop || true
/etc/init.d/mwan3 disable
mkdir -m 700 /tmp/ordinary-fixture /tmp/ordinary-fixture/keys /tmp/ordinary-fixture/repo
apk info -v elysiumd
'@
    $metadata = Guest 'apk --no-network --no-cache --repositories-file /dev/null adbdump --format json /tmp/native-module-product.apk' | ConvertFrom-Json
    $packed = @($metadata.paths | Where-Object name -ceq 'usr/sbin' | ForEach-Object files | Where-Object name -ceq 'elysiumd')
    $installedHash = Guest 'sha256sum /usr/sbin/elysiumd | cut -d" " -f1'
    if ($packed.Count -ne 1 -or $packed[0].hash -cnotmatch '^[0-9a-f]{64}$' -or $installedHash -cne $packed[0].hash) { throw 'Installed daemon differs from the verified APK payload.' }
    $facts.installedBinarySha256 = $installedHash
    $facts.installedInitSha256 = Guest 'sha256sum /etc/init.d/elysium-package-rpcd | cut -d" " -f1'
    if ($facts.installedInitSha256 -cne (Digest (Join-Path $root 'platform/openwrt/package/elysiumd/files/elysium-package-rpcd.init'))) { throw 'Installed init script differs.' }
    foreach ($name in @($fixture.oldPackage,$fixture.index,$fixture.publicKey)) {
        $parent = if ($name -ceq $fixture.publicKey) { 'keys' } else { 'repo' }
        Upload (Join-Path $OrdinaryFileFixtureDirectory $name) "/tmp/ordinary-fixture/$parent/$name" $fixture.files[$name]
    }
    Upload (Join-Path $inputs "packages/$($official.filename)") "/root/package-artifact-cache/$($official.filename)" $official.sha256
    $facts.phase = 'prepare-native-module-and-managed-service'
    $facts.moduleSeed = Guest @'
set -eu
fixture=/tmp/ordinary-fixture
old="$fixture/repo/rpcd-mod-ucode-2026.07.19~e37ed9d8-r0.apk"
if apk --no-network --no-cache --repositories-file /dev/null --keys-dir /etc/apk/keys verify "$old" >"$fixture/stock-refusal.log" 2>&1; then exit 1; fi
grep -q 'UNTRUSTED signature' "$fixture/stock-refusal.log"
apk --no-network --no-cache --repositories-file /dev/null --keys-dir "$fixture/keys" verify "$old" "$fixture/repo/packages.adb"
apk --no-network --no-cache --repositories-file /dev/null --keys-dir "$fixture/keys" --repository "$fixture/repo/packages.adb" add -- 'rpcd-mod-ucode=2026.07.19~e37ed9d8-r0'
sed -i 's/^rpcd-mod-ucode=.*/rpcd-mod-ucode/' /etc/apk/world
rm -f "$fixture/keys/elysium-ordinary-fixture.rsa.pub"
mkdir -p /usr/share/rpcd/ucode
cat >/usr/share/rpcd/ucode/elysium-test-module <<'UCODE'
return {
    elysium_test_module: {
        ping: { call: function() { return { backend: 'ucode', value: 266 }; } }
    }
};
UCODE
chmod 644 /usr/share/rpcd/ucode/elysium-test-module
uci set elysiumd.main.package_managed_rpcd_enabled=1
uci commit elysiumd
/etc/init.d/elysium-package-rpcd enable
/etc/init.d/elysium-package-rpcd start
test "$(readlink /etc/rc.d/S09elysium-package-rpcd)" = '../init.d/elysium-package-rpcd'
# The disposable candidate worker needs its bounded controllers during seeding.
for controller in cpu memory pids; do
    grep -qw "$controller" /sys/fs/cgroup/cgroup.subtree_control || printf '+%s\n' "$controller" >/sys/fs/cgroup/cgroup.subtree_control
    grep -qw "$controller" /sys/fs/cgroup/elysium-packages/cgroup.subtree_control || printf '+%s\n' "$controller" >/sys/fs/cgroup/elysium-packages/cgroup.subtree_control
done
ubus -t 3 call elysium_test_module ping '{}'
'@
    $facts.phase = 'native-module-file-switch-before-terminal'
    $facts.seedOutput = Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe seed-managed-module-boot'
    $facts.applied = Guest 'cat /root/package-service-tests/native-module-boot-seed.json' | ConvertFrom-Json
    if ($facts.applied.original.files.'/usr/lib/rpcd/ucode.so'.sha256 -cne $fixture.oldLibrarySha256 -or
        $facts.applied.applied.files.'/usr/lib/rpcd/ucode.so'.sha256 -cne $fixture.newLibrarySha256 -or
        $facts.applied.record.state -cne 'applying' -or $facts.applied.productSha256 -cne $installedHash) { throw 'Unexpected module state before reboot.' }
    $id = $facts.applied.planId
    if ($id -cnotmatch '^tx-[0-9a-f]{64}$') { throw 'Unexpected module transaction ID.' }
    $fileJournal = Guest "cat /etc/elysium/package-file-publications/$id/manifest.json" | ConvertFrom-Json
    $facts.journalVolumes = $fileJournal.boot_volumes
    if ($facts.journalVolumes.journal_flags -ne 128 -or $facts.journalVolumes.journal_inode -le 0 -or
        ($facts.journalVolumes.target -join ',') -cne ($facts.journalVolumes.journal -join ',')) { throw 'The installed boot journal did not bind the inherited directory flags and root volume.' }
    $facts.phase = 'native-module-installed-init-reboot'
    & ssh @sshArgs 'sync && reboot -f' 2>$null | Out-Null
    $facts.recoveryBoot = Wait-GuestBoot $facts.applied.bootId
    $null = Guest @'
set -eu
for disk in /sys/block/vd*; do
    [ "$(cat "$disk/serial" 2>/dev/null)" = ely-service ] || continue
    [ "$(cat "$disk/size")" = 1048576 ] || continue
    mount -t ext4 -o nosuid,nodev "/dev/${disk##*/}" /root/package-service-tests
    exit 0
done
exit 1
'@
    $facts.verifyOutput = Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe verify-managed-module-boot'
    $facts.guest = Guest 'cat /root/package-service-tests/native-module-boot-proof.json' | ConvertFrom-Json
    $facts.stockKeySetAfter = Guest 'find /etc/apk/keys -type f -exec sha256sum {} \; | sort'
    if ($facts.guest.status -cne 'PASS' -or $facts.guest.bootId -cne $facts.recoveryBoot -or
        $facts.guest.record.state -cne 'rolledBack' -or $facts.guest.record.revision -ne 5 -or
        $facts.guest.runningService.rpc.backend -cne 'ucode' -or $facts.guest.remainingImages -ne 0 -or
        $facts.stockKeySetBefore -cne $facts.stockKeySetAfter) { throw 'Installed managed rpcd startup proof differs.' }
    $facts.phase = 'complete'
}
function Test-OrdinaryFiles {
    $facts.phase = 'seed-signed-ordinary-fixture'
    $facts.fixture = $fixture
    $null = Guest 'mkdir -m 700 /tmp/ordinary-fixture /tmp/ordinary-fixture/keys /tmp/ordinary-fixture/repo'
    $paths = @{
        $fixture.oldPackage = "/tmp/ordinary-fixture/repo/$($fixture.oldPackage)"
        $fixture.index = '/tmp/ordinary-fixture/repo/packages.adb'
        $fixture.publicKey = "/tmp/ordinary-fixture/keys/$($fixture.publicKey)"
    }
    foreach ($file in $paths.Keys) {
        if ($fixture.files[$file] -cnotmatch '^[0-9a-f]{64}$') { throw 'Missing fixture digest.' }
        Upload (Join-Path $OrdinaryFileFixtureDirectory $file) $paths[$file] $fixture.files[$file]
    }
    Upload (Join-Path $inputs "packages/$($official.filename)") "/root/package-artifact-cache/$($official.filename)" $official.sha256
    $facts.stockKeySetBefore = Guest 'find /etc/apk/keys -type f -exec sha256sum {} \; | sort'
    $facts.seed = Guest @'
set -eu
fixture=/tmp/ordinary-fixture
old="$fixture/repo/libnl-tiny1-2025.12.02~40493a65-r0.apk"
if apk --no-network --no-cache --repositories-file /dev/null --keys-dir /etc/apk/keys verify "$old" >"$fixture/stock-refusal.log" 2>&1; then exit 1; fi
grep -q 'UNTRUSTED signature' "$fixture/stock-refusal.log"
apk --no-network --no-cache --repositories-file /dev/null --keys-dir "$fixture/keys" verify "$old" "$fixture/repo/packages.adb"
apk --no-network --no-cache --repositories-file /dev/null --keys-dir "$fixture/keys" --repository "$fixture/repo/packages.adb" add -- 'libnl-tiny1=2025.12.02~40493a65-r0'
apk --no-network --no-cache --repositories-file /dev/null info -e 'libnl-tiny1=2025.12.02~40493a65-r0'
rm "$fixture/keys/elysium-ordinary-fixture.rsa.pub"
test ! -e /etc/apk/keys/elysium-ordinary-fixture.rsa.pub
sha256sum /usr/lib/libnl-tiny.so.1
'@
    if ($facts.seed -notmatch [regex]::Escape($fixture.oldLibrarySha256)) { throw 'Guest old library differs from the signed fixture.' }
    $facts.phase = 'original-ordinary-file-upgrade'
    $command = if ($BootFileRollback) { 'seed-boot-file-rollback' } elseif ($RestartBootFileRecovery) { 'seed-boot-file-completion' } elseif ($InterruptFileCommit) { 'interrupt-business-file-completion' } elseif ($FinalizeFileTransaction -and $FailBusinessHealth) { 'finalize-business-file-failure' } elseif ($FinalizeFileTransaction) { 'finalize-business-file-upgrade' } elseif ($FailBusinessHealth) { 'seed-business-file-failure' } elseif ($CheckBusinessHealth) { 'seed-business-file-upgrade' } elseif ($CheckActiveJointFileRecovery) { 'seed-active-joint-file-upgrade' } elseif ($CheckActiveFileRecovery) { 'seed-active-file-upgrade' } elseif ($CheckJointFileRecovery) { 'seed-joint-file-upgrade' } elseif ($CheckBoundFileRecovery) { 'seed-bound-file-upgrade' } else { 'seed-ordinary-file-upgrade' }
    $output = (& ssh @sshArgs "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe $command" 2>&1 | Out-String).Trim()
    $exitCode = $LASTEXITCODE
    Set-Content -LiteralPath "$case/ordinary-output.log" -Value $output -Encoding utf8NoBOM
    if ($exitCode) { throw "Ordinary file probe failed: $output" }
    if ($RestartBootFileRecovery) {
        Test-OrdinaryBootRecovery
    } elseif ($FinalizeFileTransaction) {
        $facts.applied = Guest 'cat /root/package-service-tests/ordinary-finalization-seed.json' | ConvertFrom-Json
        $facts.phase = 'finish-file-completion-independent-process'
        $facts.finishOutput = Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe finish-business-file-completion'
        $facts.guest = Guest 'cat /root/package-service-tests/ordinary-finalization-proof.json' | ConvertFrom-Json
        $proof = $facts.guest
        $expectedState = if ($FailBusinessHealth) { 'rolledBack' } else { 'succeeded' }
        $expectedPhase = if ($FailBusinessHealth) { 'restored' } else { 'committed' }
        $expectedHash = if ($FailBusinessHealth) { $fixture.oldLibrarySha256 } else { $fixture.newLibrarySha256 }
        if ($proof.status -cne 'PASS' -or $proof.pid -eq $facts.applied.pid -or
            $proof.first.record.state -cne $expectedState -or $proof.repeated.record.state -cne $expectedState -or
            $proof.first.publication.phase -cne $expectedPhase -or $proof.remainingImages -ne 0 -or
            $facts.applied.file.sha256 -cne $expectedHash -or $proof.seed.business.originalCounter -cne "41`n" -or
            $proof.seed.business.candidateCounter -cne "42`n" -or !$proof.business.stopped -or
            $proof.marker.completion.manifest_sha256 -cne $proof.first.publication.manifestSha256 -or
            ($proof.first.record | ConvertTo-Json -Depth 12 -Compress) -cne ($proof.repeated.record | ConvertTo-Json -Depth 12 -Compress)) {
            throw 'File finalization or independent completion evidence differs.'
        }
        if ($InterruptFileCommit -and (!$facts.applied.newWorkBlocked -or $facts.applied.filePhase -cne 'applied' -or
            $facts.applied.remainingImages -ne 6 -or !$facts.applied.interrupted)) { throw 'Commit interruption did not preserve a gated success decision.' }
    } elseif ($FailBusinessHealth) {
        $facts.guest = Guest 'cat /root/package-service-tests/ordinary-business-failure.json' | ConvertFrom-Json
        $proof = $facts.guest
        $failed = @($proof.business.checks | Where-Object httpStatus -eq 500)
        $original = @($proof.business.checks | Where-Object release -ceq 'original')
        if ($proof.status -cne 'PASS' -or !$proof.nativeUnchanged -or $proof.packageState -cne 'recoveryRequired' -or
            $proof.restoredPublication.scope -cne 'activePayloadAndApkPublication' -or $proof.restoredPublication.phase -cne 'restored' -or
            !$proof.business.prepared -or $proof.business.synced -or !$proof.business.stopped -or
            $proof.business.originalCounter -cne "41`n" -or $proof.business.candidateCounter -cne "42`n" -or
            $failed.Count -ne 1 -or $failed[0].response.netlink -ne $true -or $failed[0].response.healthy -ne $false -or
            $failed[0].response.counter -ne 42 -or $failed[0].file.sha256 -cne $fixture.newLibrarySha256 -or
            $original.Count -lt 2 -or @($original | Where-Object {$_.httpStatus -ne 200 -or $_.response.counter -ne 41 -or $_.response.netlink -ne $true}).Count -ne 0 -or
            ($proof.before | ConvertTo-Json -Compress) -cne ($proof.restoredFile | ConvertTo-Json -Compress) -or
            ($proof.accountingBefore | ConvertTo-Json -Compress -Depth 7) -cne ($proof.accountingRestored | ConvertTo-Json -Compress -Depth 7)) {
            throw 'Business health failure did not restore the original files and original state.'
        }
    } elseif ($CheckBoundFileRecovery) {
        Test-BoundFileRecovery
    } else {
        $facts.guest = Guest 'cat /root/package-service-tests/ordinary-proof.json' | ConvertFrom-Json
    $proof = $facts.guest
    $file = $proof.files
    $source = $file.source.release
    if ($proof.status -cne 'PASS' -or !$proof.nativeUnchanged -or !$proof.privateTerminalOnly -or
        !$proof.parent.kernelQuiescent -or !$proof.worker.payloadStopped -or !$proof.worker.candidateUnmounted -or
        $proof.planId -cne ('tx-' + $proof.parent.planSha256) -or $source.admittedRecordSha256 -cne $proof.parent.admittedRecordSha256 -or
        $source.artifactSha256 -cne $official.sha256 -or $source.installedDatabaseSha256 -ceq $source.candidateDatabaseSha256 -or
        $file.before.sha256 -cne $fixture.oldLibrarySha256 -or $file.before.mtime -ne $fixture.oldMtime -or
        $file.applied.sha256 -cne $fixture.newLibrarySha256 -or $file.applied.mtime -ne $fixture.newMtime -or
        $file.applied.inode -eq $file.before.inode -or $file.applied.mode -ne 420 -or $file.applied.mtimeNsec -ne 0 -or $file.applied.inodeFlags -ne 128 -or
        ($file.before | ConvertTo-Json -Compress) -cne ($file.restored | ConvertTo-Json -Compress) -or
        $file.confirmed.sha256 -cne $fixture.newLibrarySha256 -or $file.confirmed.inodeFlags -ne $file.applied.inodeFlags -or
        $file.rollbackJournal.phase -cne 'restored' -or $file.confirmJournal.phase -cne 'committed' -or
        $file.rollbackJournal.release.artifactSha256 -cne $official.sha256 -or $file.confirmJournal.release.artifactSha256 -cne $official.sha256) {
        throw 'Unexpected ordinary file publication evidence.'
    }
    }
    $facts.stockKeySetAfter = Guest 'find /etc/apk/keys -type f -exec sha256sum {} \; | sort'
    $facts.guestLibraryAfter = Guest 'sha256sum /usr/lib/libnl-tiny.so.1 | cut -d" " -f1'
    $expectedFinalLibrary = if (($FinalizeFileTransaction -and !$FailBusinessHealth) -or ($RestartBootFileRecovery -and !$BootFileRollback)) { $fixture.newLibrarySha256 } else { $fixture.oldLibrarySha256 }
    if ($facts.stockKeySetBefore -cne $facts.stockKeySetAfter -or $facts.guestLibraryAfter -cne $expectedFinalLibrary) {
        throw 'The original guest package or OpenWrt trust keys changed during private publication.'
    }
    $facts.phase = 'complete'
}
function Test-OrdinaryBootRecovery {
    $facts.phase = 'install-isolated-ordinary-boot-hooks'
    $facts.applied = Guest 'cat /root/package-service-tests/ordinary-boot-seed.json' | ConvertFrom-Json
    $null = Guest @'
set -eu
cat >/etc/init.d/elysium-test-file-recovery <<'RECOVER'
#!/bin/sh /etc/rc.common
START=16
start() {
    root=/root/package-service-tests
    for disk in /sys/block/vd*; do
        [ "$(cat "$disk/serial" 2>/dev/null)" = ely-service ] || continue
        [ "$(cat "$disk/size")" = 1048576 ] || continue
        mount -t ext4 -o nosuid,nodev "/dev/${disk##*/}" "$root" || return 1
        # The isolated HTTP adapter runs before the ordinary network init script.
        /bin/busybox ifconfig lo 127.0.0.1 netmask 255.0.0.0 up >"$root/ordinary-boot-recovery.log" 2>&1 || return 1
        ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe recover-boot-files >>"$root/ordinary-boot-recovery.log" 2>&1
        return $?
    done
    return 1
}
RECOVER
cat >/etc/init.d/elysium-test-file-consumer <<'CONSUMER'
#!/bin/sh /etc/rc.common
START=17
start() {
    root=/root/package-service-tests
    [ -s "$root/ordinary-boot-recovered.json" ] || return 1
    ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe start-boot-file-consumer >"$root/ordinary-boot-consumer.log" 2>&1
}
CONSUMER
chmod 700 /etc/init.d/elysium-test-file-recovery /etc/init.d/elysium-test-file-consumer
/etc/init.d/elysium-test-file-recovery enable
/etc/init.d/elysium-test-file-consumer enable
sync
'@
    $facts.phase = 'ordinary-file-reboot'
    & ssh @sshArgs 'reboot -f' 2>$null | Out-Null
    $facts.recoveryBoot = Wait-GuestBoot $facts.applied.bootId
    $dependent = ''
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        $dependent = Guest 'cat /root/package-service-tests/ordinary-boot-dependent.json 2>/dev/null || true'
        if ($dependent) { break }
        Start-Sleep -Milliseconds 250
    }
    if (!$dependent) {
        $diagnostics = Guest 'cat /root/package-service-tests/ordinary-boot-recovery.log /root/package-service-tests/ordinary-boot-consumer.log 2>/dev/null || true'
        throw "Boot recovery or the dependent start failed. $diagnostics"
    }
    $facts.dependent = $dependent | ConvertFrom-Json
    $facts.guest = Guest 'cat /root/package-service-tests/ordinary-boot-recovered.json' | ConvertFrom-Json
    $proof = $facts.guest
    $state = if ($BootFileRollback) { 'rolledBack' } else { 'succeeded' }
    $phase = if ($BootFileRollback) { 'restored' } else { 'committed' }
    $version = if ($BootFileRollback) { '2025.12.02~40493a65-r0' } else { '2025.12.02~40493a65-r1' }
    $counter = if ($BootFileRollback) { 41 } else { 42 }
    $check = $facts.dependent.business.checks[0]
    if ($proof.status -cne 'PASS' -or $proof.bootId -cne $facts.recoveryBoot -or $proof.bootId -ceq $facts.applied.bootId -or
        $proof.result.publication.planId -cne $facts.applied.planId -or $proof.result.record.state -cne $state -or
        $proof.result.publication.phase -cne $phase -or $proof.accounting.version -cne $version -or
        $proof.remainingImages -ne 0 -or !$proof.secondBootScanNoop -or !$facts.applied.sameBootRefused -or
        $facts.dependent.bootId -cne $proof.bootId -or $facts.dependent.pid -eq $proof.pid -or !$facts.dependent.afterRecovery -or
        $check.httpStatus -ne 200 -or !$check.response.netlink -or $check.response.counter -ne $counter -or
        $check.mappedLibraryInode -ne $proof.file.inode) { throw 'Automatic boot recovery or dependent startup differs.' }
}
function Test-BoundFileRecovery {
    $facts.phase = 'original-transaction-file-recovery'
    $facts.applied = Guest 'cat /root/package-service-tests/ordinary-bound-applied.json' | ConvertFrom-Json
    $seed = $facts.applied
    if ($seed.planId -cnotmatch '^tx-[0-9a-f]{64}$' -or $seed.planId -cne ('tx-' + $seed.parent.planSha256) -or
        !$seed.parent.kernelQuiescent -or $seed.publication.phase -cne 'applied' -or
        $seed.publication.release.admittedRecordSha256 -cne $seed.parent.admittedRecordSha256 -or
        $seed.publication.release.artifactSha256 -cne $official.sha256 -or
        $seed.before.sha256 -cne $fixture.oldLibrarySha256 -or $seed.applied.sha256 -cne $fixture.newLibrarySha256) {
        throw 'The bound publication did not reach the original Applied window.'
    }
    $linkPath = "/root/package-service-tests/journal/$($seed.planId)/file-publication.json"
    $facts.originalLink = Guest "cat '$linkPath'" | ConvertFrom-Json
    $link = $facts.originalLink.link
    if ($link.schemaVersion -ne 1 -or $link.planSha256 -cne $seed.parent.planSha256 -or
        $link.admittedRecordSha256 -cne $seed.parent.admittedRecordSha256 -or
        $link.manifestSha256 -cne $seed.publication.manifestSha256) { throw 'Original transaction has the wrong file link.' }
    if ($RestartBeforeBoundFileRecovery) {
        $facts.phase = 'bound-file-guest-restart'
        & ssh @sshArgs 'sync && /sbin/reboot -f' 2>$null | Out-Null
        $facts.recoveryBoot = Wait-GuestBoot $seed.bootId
        $device = Guest 'for disk in /sys/block/vd*; do if [ "$(cat "$disk/serial" 2>/dev/null)" = ely-service ] && [ "$(cat "$disk/size")" = 1048576 ]; then basename "$disk"; fi; done'
        if ($device -notmatch '^vd[a-z]+$') { throw 'Disposable service disk identity differs after restart.' }
        $null = Guest "set -eu; test -x /root/package-service-probe; mount -t ext4 -o nosuid,nodev /dev/$device /root/package-service-tests"
        $afterRestart = Guest "cat '$linkPath'" | ConvertFrom-Json
        if (($afterRestart | ConvertTo-Json -Compress -Depth 5) -cne ($facts.originalLink | ConvertTo-Json -Compress -Depth 5)) {
            throw 'The original file publication link changed across restart.'
        }
    }
    $facts.phase = 'original-transaction-file-recovery'
    $null = Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe recover-bound-file-upgrade'
    $facts.guest = Guest 'cat /root/package-service-tests/ordinary-bound-proof.json' | ConvertFrom-Json
    $proof = $facts.guest
    $expectedBoot = if ($RestartBeforeBoundFileRecovery) { $facts.recoveryBoot } else { $seed.bootId }
    if ($proof.status -cne 'PASS' -or ($proof.pid -eq $seed.pid -and $proof.bootId -ceq $seed.bootId) -or $proof.planId -cne $seed.planId -or
        $proof.packageState -cne 'recoveryRequired' -or !$proof.nativeUnchanged -or $proof.bootId -cne $expectedBoot -or
        $proof.apkAccountingDriftRejected -ne $true -or !$seed.publication.release.accounting -or
        $proof.newKernel -ne [bool]$RestartBeforeBoundFileRecovery -or
        $proof.restoredPublication.phase -cne 'restored' -or $proof.repeatPublication.phase -cne 'restored' -or
        $proof.restoredPublication.manifestSha256 -cne $link.manifestSha256 -or
        ($proof.restoredFile | ConvertTo-Json -Compress) -cne ($seed.before | ConvertTo-Json -Compress)) {
        throw 'The independent recovery did not restore the original bound file.'
    }
    if ($CheckJointFileRecovery -or $CheckActiveJointFileRecovery) {
        $before = $seed.accountingBefore
        $after = $seed.accountingApplied
        $source = $seed.publication.release
        $expectedScope = if ($CheckActiveJointFileRecovery) { 'activePayloadAndApkPublication' } else { 'privatePayloadAndApkPublication' }
        if ($seed.publication.scope -cne $expectedScope -or $seed.publication.files -ne 6 -or
            $proof.restoredPublication.scope -cne $seed.publication.scope -or $proof.restoredPublication.files -ne 6 -or
            $before.version -cne $fixture.oldVersion -or $after.version -cne $fixture.newVersion -or
            $before.stateSha256 -cne $source.accounting.originalStateSha256 -or $after.stateSha256 -cne $source.accounting.candidateStateSha256 -or
            $before.files.'apk-record-installed'.sha256 -cne $source.installedDatabaseSha256 -or
            $after.files.'apk-record-installed'.sha256 -cne $source.candidateDatabaseSha256 -or
            ($proof.accountingRestored | ConvertTo-Json -Compress -Depth 7) -cne ($before | ConvertTo-Json -Compress -Depth 7)) {
            throw 'Joint recovery did not switch and restore the five private APK records.'
        }
    }
    if ($CheckActiveFileRecovery) {
        $expectedScope = if ($CheckActiveJointFileRecovery) { 'activePayloadAndApkPublication' } else { 'activeOrdinaryFilePublication' }
        $expectedFiles = if ($CheckActiveJointFileRecovery) { 6 } else { 1 }
        if ($seed.publication.scope -cne $expectedScope -or $seed.publication.files -ne $expectedFiles -or
            $seed.activeSystemTarget -ne $true -or $proof.activeSystemTarget -ne $true -or
            $proof.restoredPublication.scope -cne $seed.publication.scope -or
            $seed.applied.inode -eq $seed.before.inode -or $seed.consumerChecks.Count -ne 1 -or
            $proof.restoredConsumerChecks.Count -ne 1 -or
            $seed.consumerChecks[0].file.sha256 -cne $fixture.newLibrarySha256 -or
            $proof.restoredConsumerChecks[0].file.sha256 -cne $fixture.oldLibrarySha256 -or
            (!$CheckBusinessHealth -and ($seed.consumerChecks[0].loader -notmatch 'libnl-tiny\.so\.1' -or
            $proof.restoredConsumerChecks[0].loader -notmatch 'libnl-tiny\.so\.1'))) {
            throw 'The actual system library was not applied, resolved and restored.'
        }
    }
    if ($CheckActiveJointFileRecovery -and (!$seed.consumerChecks[0].nativeLockHeld -or
        !$seed.consumerChecks[0].coordinatorLockHeld -or !$seed.consumerChecks[0].candidateUnmounted)) {
        throw 'Active joint publication lost its original locks or ran before candidate mount cleanup.'
    }
    if ($CheckBusinessHealth) {
        $candidate = @($seed.business.checks | Where-Object release -cne 'original')
        $restored = $proof.restoredConsumerChecks[0]
        if (!$seed.business.prepared -or !$seed.business.synced -or !$seed.business.stopped -or
            $seed.business.originalCounter -cne "41`n" -or $seed.business.candidateCounter -cne "42`n" -or
            $candidate.Count -ne 2 -or $candidate[0].synced -or !$candidate[1].synced -or
            @($candidate | Where-Object {$_.httpStatus -ne 200 -or $_.response.counter -ne 42 -or $_.response.netlink -ne $true -or $_.mappedLibraryInode -ne $seed.applied.inode}).Count -ne 0 -or
            $restored.httpStatus -ne 200 -or $restored.response.counter -ne 41 -or $restored.response.netlink -ne $true -or
            $restored.mappedLibraryInode -ne $seed.before.inode -or !$proof.business.stopped) {
            throw 'Business state was not copied, persisted, checked and restored with the native library.'
        }
    }
}
function Wait-GuestBoot([string]$PreviousBoot = '') {
    $deadline = (Get-Date).AddSeconds(120)
    do {
        if ($vm.HasExited -or (Get-Date) -ge $deadline) { throw 'Isolated guest did not boot.' }
        $boot = ((& ssh @sshArgs 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
        if ($LASTEXITCODE -eq 0 -and $boot -match '^[a-f0-9-]{36}$' -and $boot -cne $PreviousBoot) { return $boot }
        Start-Sleep -Milliseconds 500
    } while ($true)
}
function Wait-GuestEvidence([string]$Path, [int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        if ($vm.HasExited -or (Get-Date) -ge $deadline) { throw "No guest evidence at $Path" }
        $output = (& ssh @sshArgs "test -s '$Path' && cat '$Path'" 2>$null | Out-String).Trim()
        if ($LASTEXITCODE -eq 0 -and $output) { return ($output | ConvertFrom-Json) }
        Start-Sleep -Seconds 1
    } while ($true)
}
function Read-Marker([string]$Configuration) {
    $read = "ubus -s /root/package-service-tests/rpcd-release/ubus.sock -t 2 call uci get '{`"config`":`"$Configuration`",`"section`":`"elysium_probe`"}'"
    (Guest $read | ConvertFrom-Json).values.marker
}
function Assert-ApkVersion([string]$Version) {
    $null = Guest "apk --no-network --no-cache --repositories-file /dev/null info -e 'rpcd=$Version'"
}
function Api-Request([string]$Method, [string]$Path, [string]$Body = '', [string]$Cookie = '', [string]$Csrf = '') {
    $headers = "Host: 127.0.0.1:9080`r`nOrigin: http://127.0.0.1:9080`r`nConnection: close`r`nContent-Type: application/json`r`nContent-Length: $([Text.Encoding]::UTF8.GetByteCount($Body))`r`n"
    if ($Cookie) { $headers += "Cookie: $Cookie`r`n" }
    if ($Csrf) { $headers += "X-Elysium-CSRF: $Csrf`r`n" }
    $requestFile = Join-Path $case 'api-request'
    [IO.File]::WriteAllText($requestFile, "$Method $Path HTTP/1.1`r`n$headers`r`n$Body")
    Upload $requestFile '/root/package-service-tests/api-request' (Digest $requestFile)
    $raw = Guest 'nc 127.0.0.1 9080 < /root/package-service-tests/api-request'
    $parts = [regex]::Split($raw, "\r?\n\r?\n", 2)
    $status = [regex]::Match($parts[0], '^HTTP/1\.1 (\d{3})')
    if (!$status.Success -or $parts.Count -ne 2) { throw 'Invalid status API HTTP reply.' }
    $cookieMatch = [regex]::Match($parts[0], '(?im)^Set-Cookie:\s*([^;\r\n]+)')
    [pscustomobject]@{ Status=[int]$status.Groups[1].Value; Body=($parts[1] | ConvertFrom-Json); Cookie=$cookieMatch.Groups[1].Value }
}
function Assert-TaskStatus([string]$Id, [string]$State, [string]$Source, [string]$Cookie) {
    if ($Id -notmatch '^tx-[a-f0-9]{64}$') { throw 'Invalid task identity in isolated evidence.' }
    $response = Api-Request 'GET' "/api/v1/ecosystem/tasks/$Id" '' $Cookie
    if ($response.Status -ne 200 -or $response.Body.taskId -cne $Id -or $response.Body.state -cne $State -or
        $response.Body.source -cne $Source -or $response.Body.schemaVersion -ne 1 -or
        $response.Body.readOnly -ne $true -or $response.Body.canExecute -ne $false -or
        @($response.Body.PSObject.Properties).Count -ne 6) { throw 'Unexpected task status response.' }
    $response.Body
}
function Check-Running-TaskApi([string]$Id) {
    $path = "/api/v1/ecosystem/tasks/$Id"
    $denied = Api-Request 'GET' $path
    if ($denied.Status -ne 401) { throw 'Anonymous task status read was accepted.' }
    $login = Api-Request 'POST' '/api/v1/auth/login' '{"username":"Elysium","password":"isolated-api-password"}'
    if ($login.Status -ne 200 -or !$login.Cookie) { throw 'Live task status login failed.' }
    $facts.taskApiRunning = Assert-TaskStatus $Id 'running' 'queue' $login.Cookie
    $invalid = Api-Request 'GET' '/api/v1/ecosystem/tasks/%2e%2e' '' $login.Cookie
    $write = Api-Request 'POST' $path '{}' $login.Cookie $login.Body.csrfToken
    if ($invalid.Status -ne 400 -or $write.Status -ne 405) { throw 'Task status accepted an invalid identifier or write.' }
    $facts.taskApiGate = [ordered]@{anonymous=$denied.Status;login=$login.Status;invalid=$invalid.Status;write=$write.Status}
}
function Check-Release-Api([string]$Active, [AllowNull()][string]$Pending) {
    $null = Guest 'set -eu; root=/root/package-service-tests; if [ ! -e "$root/status-credential.json" ]; then printf "isolated-api-password\nisolated-api-password\n" | ELYSIUMD_AUTH_CREDENTIAL="$root/status-credential.json" "$root/status-product" --create-admin-credential; fi'
    $setup = @'
set -eu
root=/root/package-service-tests
mkdir -p /etc/elysium/auth /etc/elysium/service-release
chmod 700 /etc/elysium /etc/elysium/auth /etc/elysium/service-release
mount -o bind "$root/rpcd-release" /etc/elysium/service-release
cp "$root/status-product" /usr/sbin/elysiumd
chmod 755 /usr/sbin/elysiumd /etc/init.d/elysiumd
cp "$root/status-credential.json" /etc/elysium/auth/admin.json
chmod 600 /etc/elysium/auth/admin.json
uci set elysiumd.main.enabled=1
uci set elysiumd.main.authentication_enabled=1
uci set elysiumd.main.package_recovery_enabled=0
uci set elysiumd.main.package_release_status_enabled=1
uci commit elysiumd
/etc/init.d/elysiumd start
'@
    if ($FinalizeTransactions) {
        $setup = $setup.Replace('uci set elysiumd.main.package_recovery_enabled=0', @'
mkdir -p /etc/elysium/package-transactions
chmod 700 /etc/elysium/package-transactions
mount -o bind "$root/journal" /etc/elysium/package-transactions
uci set elysiumd.main.package_recovery_enabled=1
uci set elysiumd.main.package_workload_recovery_enabled=1
'@)
    }
    if ($NativeManaged) {
        $setup = $setup.Replace('mount -o bind "$root/rpcd-release" /etc/elysium/service-release', ':')
        $setup = $setup.Replace('mount -o bind "$root/journal" /etc/elysium/package-transactions', ':')
    }
    $null = Guest $setup
    try {
        $deadline = (Get-Date).AddSeconds(10)
        do {
            $ready = (& ssh @sshArgs 'netstat -lnt | grep -q 127.0.0.1:9080' 2>$null | Out-String)
            if ($LASTEXITCODE -eq 0) { break }
            if ((Get-Date) -ge $deadline) { throw 'Status API did not start.' }
            Start-Sleep -Milliseconds 100
        } while ($true)
        $denied = Api-Request 'GET' '/api/v1/ecosystem/release'
        if ($denied.Status -ne 401) { throw 'Status API accepted an anonymous read.' }
        $login = Api-Request 'POST' '/api/v1/auth/login' '{"username":"Elysium","password":"isolated-api-password"}'
        $facts.statusApiLoginStatus = $login.Status
        if ($login.Status -ne 200 -or !$login.Cookie) { throw "Status API login failed ($($login.Status), $($login.Body.error))." }
        $read = Api-Request 'GET' '/api/v1/ecosystem/release' '' $login.Cookie
        if ($read.Status -ne 200 -or $read.Body.activeRelease -cne $Active -or
            [string]$read.Body.pendingRelease -cne [string]$Pending -or $read.Body.readOnly -ne $true -or
            $read.Body.canExecute -ne $false -or @($read.Body.PSObject.Properties).Count -ne 5) { throw 'Unexpected release API response.' }
        $recovery = Api-Request 'GET' '/api/v1/ecosystem/recovery' '' $login.Cookie
        if ($FinalizeTransactions) {
            $expectedState = if ($Active -ceq 'original') { 'rolledBack' } else { 'succeeded' }
            $count = if ($expectedState -ceq 'succeeded') { $recovery.Body.succeeded } else { $recovery.Body.rolledBack }
            if ($recovery.Status -ne 200 -or $recovery.Body.status -cne 'noOutstandingTransactions' -or
                $recovery.Body.transactions -ne 1 -or $count -ne 1 -or $recovery.Body.recoveryRequired -ne 0 -or
                $recovery.Body.incomplete -ne 0 -or $recovery.Body.canExecute -ne $false) { throw 'Finalized recovery API counts differ.' }
            $history = Api-Request 'GET' '/api/v1/ecosystem/transactions' '' $login.Cookie
            if ($history.Status -ne 200 -or $history.Body.operations.Count -ne 1 -or
                $history.Body.operations[0].state -cne $expectedState -or $history.Body.operations[0].package -cne 'rpcd' -or
                $history.Body.readOnly -ne $true -or $history.Body.canExecute -ne $false) { throw 'Finalized operation history differs.' }
            $facts.transactionHistory = $history.Body
            $facts.recoveryStatus = $recovery.Body
            if ($CheckTaskApi) {
                if ($history.Body.operations[0].id -cne $facts.taskApiRunning.taskId) { throw 'The recovered task identifier changed.' }
                $facts.taskApiAfterBoot = Assert-TaskStatus $facts.taskApiRunning.taskId $expectedState 'journal' $login.Cookie
                $missingId = 'tx-' + ('0' * 64)
                $missing = Api-Request 'GET' "/api/v1/ecosystem/tasks/$missingId" '' $login.Cookie
                if ($missing.Status -ne 404 -or $missing.Body.error -cne 'package_task_not_found') { throw 'Missing task was not reported as absent.' }
                $facts.taskApiMissingStatus = $missing.Status
            }
        } elseif ($recovery.Status -ne 503 -or $recovery.Body.error -cne 'package_recovery_unconfigured') {
            throw 'Expected independently enabled release status without journal recovery.'
        }
        $write = Api-Request 'POST' '/api/v1/ecosystem/release' '{}' $login.Cookie $login.Body.csrfToken
        if ($write.Status -ne 405) { throw 'Release API accepted a write request.' }
        $facts.releaseApiChecks.Add([pscustomobject]@{
            active=$Active; pending=$Pending; anonymous=$denied.Status; login=$login.Status;
            read=$read.Status; write=$write.Status; recovery=$recovery.Status
        })
        $read.Body
    } finally {
        $null = Guest '/etc/init.d/elysiumd stop; logread -e elysiumd > /root/package-service-tests/status-api.log'
    }
}
function Read-NativeRpcd([string]$ExpectedProgram) {
    $list = Guest 'ubus -t 2 call service list ''{"name":"elysium-rpcd","verbose":true}''' | ConvertFrom-Json
    $instance = $list.'elysium-rpcd'.instances.main
    $selected = if ($ExpectedProgram -ceq '/sbin/rpcd') { 'original' } else { $release }
    if ($instance.running -ne $true -or $instance.pid -lt 2 -or $instance.command.Count -ne 3 -or
        $instance.command[0] -cne '/usr/sbin/elysiumd' -or $instance.command[1] -cne '--package-managed-rpcd-process' -or
        $instance.command[2] -cne $selected) { throw 'Managed procd instance differs from the selected program.' }
    $pidValue = [uint32]$instance.pid
    $exe = ((Guest "ls -Ldi '/proc/$pidValue/exe'") -split '\s+')[0]
    $expectedInode = ((Guest "ls -Ldi '$ExpectedProgram'") -split '\s+')[0]
    if ($exe -notmatch '^\d+$' -or $exe -cne $expectedInode) { throw 'procd pid is not running the selected program inode.' }
    if ((Guest "cat '/proc/$pidValue/cgroup'") -cne '0::/elysium-rpcd') { throw 'Managed process escaped its service cgroup.' }
    $null = Guest 'set -e; ubus -t 2 call session list; test ! -e /etc/uci-defaults/50-migrate-rpcd-ubus-sock.sh; ! /etc/init.d/rpcd enabled'
    [ordered]@{ pid=$pidValue; command=$instance.command; executable=$exe; nativeRpc=$true }
}
function Wait-NativeHttp {
    $deadline = (Get-Date).AddSeconds(15)
    do {
        $null = & ssh @sshArgs 'netstat -lnt | grep -q 127.0.0.1:9080' 2>$null
        if (!$LASTEXITCODE) { return }
        if ((Get-Date) -ge $deadline) { throw 'Native submission server did not start.' }
        Start-Sleep -Milliseconds 100
    } while ($true)
}
function Login-NativeHttp {
    $login = Api-Request 'POST' '/api/v1/auth/login' '{"username":"Elysium","password":"isolated-task-password"}'
    if ($login.Status -ne 200 -or !$login.Cookie) { throw 'Native submission login failed.' }
    $login
}
function Test-NativeHttp {
    $facts.phase = 'native-http-provision'
    $prepared = Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_NATIVE_HTTP=1 /root/package-service-probe seed-upgrade-native' | ConvertFrom-Json
    if ($prepared.status -cne 'PASS' -or $prepared.planId -notmatch '^tx-[a-f0-9]{64}$') { throw 'Native HTTP preparation failed.' }
    $body = @{intent=@{action='upgrade';package='rpcd'};expectedPlanId=$prepared.planId} | ConvertTo-Json -Compress
    $null = Guest @'
set -eu
chmod 755 /etc/init.d/elysiumd
uci set elysiumd.main.enabled=1
uci set elysiumd.main.authentication_enabled=1
uci set elysiumd.main.package_recovery_enabled=1
uci set elysiumd.main.package_workload_recovery_enabled=1
uci set elysiumd.main.package_release_status_enabled=1
uci set elysiumd.main.package_configuration=/root/package-service-tests/config
uci set elysiumd.main.package_artifact_cache=/root/package-artifact-cache
uci set elysiumd.main.package_staging_parent=/root/package-service-tests
uci commit elysiumd
/etc/init.d/elysiumd start
'@
    Wait-NativeHttp
    $login = Login-NativeHttp
    $disabled = Api-Request 'POST' '/api/v1/ecosystem/tasks' $body $login.Cookie $login.Body.csrfToken
    if ($disabled.Status -ne 503 -or $disabled.Body.error -cne 'package_submission_unconfigured') { throw 'Submission was enabled by default.' }
    if ($CheckExecutionCapabilities) {
        $capability = Api-Request 'GET' '/api/v1/ecosystem/capabilities' '' $login.Cookie
        if ($capability.Status -ne 200 -or $capability.Body.submissionEnabled -ne $false -or @($capability.Body.supportedIntents).Count -ne 0) { throw 'Default-disabled capability query differs.' }
        $facts.nativeCapabilitiesDisabled = $capability.Body
    }
    $null = Guest 'set -eu; /etc/init.d/elysiumd stop; uci set elysiumd.main.package_rpcd_upgrade_enabled=1; uci commit elysiumd; /etc/init.d/elysiumd enable; /etc/init.d/elysiumd start'
    Wait-NativeHttp
    $login = Login-NativeHttp
    if ($CheckExecutionCapabilities) {
        $anonymousCapability = Api-Request 'GET' '/api/v1/ecosystem/capabilities'
        $capability = Api-Request 'GET' '/api/v1/ecosystem/capabilities' '' $login.Cookie
        if ($anonymousCapability.Status -ne 401 -or $capability.Status -ne 200 -or $capability.Body.source -cne 'openwrt' -or
            $capability.Body.submissionEnabled -ne $true -or @($capability.Body.supportedIntents).Count -ne 1 -or
            $capability.Body.supportedIntents[0].action -cne 'upgrade' -or $capability.Body.supportedIntents[0].package -cne 'rpcd' -or
            $capability.Body.requiresCapability -cne 'package.write' -or $capability.Body.requiresReviewedPlan -ne $true -or
            @($capability.Body.PSObject.Properties).Count -ne 6) { throw 'Configured native capability query differs.' }
        $facts.nativeCapabilitiesEnabled = $capability.Body
        $facts.nativeCapabilitiesAnonymous = $anonymousCapability.Status
    }
    if ($CheckTaskList) {
        $anonymousList = Api-Request 'GET' '/api/v1/ecosystem/tasks'
        $beforeList = Api-Request 'GET' '/api/v1/ecosystem/tasks' '' $login.Cookie
        if ($anonymousList.Status -ne 401 -or $beforeList.Status -ne 200 -or $null -eq $beforeList.Body.queue.tasks -or
            $null -eq $beforeList.Body.journal.tasks -or @($beforeList.Body.queue.tasks).Count -ne 0 -or @($beforeList.Body.journal.tasks).Count -ne 0) { throw 'Initial native task discovery differs.' }
        $facts.nativeTaskListAnonymous = $anonymousList.Status
        $facts.nativeTaskListBefore = $beforeList.Body
    }
    $anonymous = Api-Request 'POST' '/api/v1/ecosystem/tasks' $body
    $csrf = Api-Request 'POST' '/api/v1/ecosystem/tasks' $body $login.Cookie
    $malformed = Api-Request 'POST' '/api/v1/ecosystem/tasks' '{"intent":{"action":"upgrade","package":"rpcd"}}' $login.Cookie $login.Body.csrfToken
    $staleBody = @{intent=@{action='upgrade';package='rpcd'};expectedPlanId=('tx-' + ('0' * 64))} | ConvertTo-Json -Compress
    $stale = Api-Request 'POST' '/api/v1/ecosystem/tasks' $staleBody $login.Cookie $login.Body.csrfToken
    $unsupportedBody = @{intent=@{action='install';package='rpcd'};expectedPlanId=$prepared.planId} | ConvertTo-Json -Compress
    $unsupported = Api-Request 'POST' '/api/v1/ecosystem/tasks' $unsupportedBody $login.Cookie $login.Body.csrfToken
    if ($anonymous.Status -ne 401 -or $csrf.Status -ne 403 -or $malformed.Status -ne 400 -or $stale.Status -ne 409 -or $unsupported.Status -ne 400) { throw 'Native HTTP submission gates differ.' }
    $null = Guest 'test -z "$(ls -A /etc/elysium/package-transactions)"'
    $review = Api-Request 'POST' '/api/v1/ecosystem/plan-review' '{"intent":{"action":"upgrade","package":"rpcd"}}' $login.Cookie $login.Body.csrfToken
    if ($review.Status -ne 200 -or $review.Body.planId -cne $prepared.planId) { throw 'Native plan review differs.' }
    $facts.nativeHttpGates = @{defaultDisabled=$disabled.Status;anonymous=$anonymous.Status;csrf=$csrf.Status;missingPlan=$malformed.Status;stalePlan=$stale.Status;unsupported=$unsupported.Status;review=$review.Status}
    $facts.phase = 'native-http-upgrade'
    $accepted = Api-Request 'POST' '/api/v1/ecosystem/tasks' $body $login.Cookie $login.Body.csrfToken
    if ($accepted.Status -ne 202 -or $accepted.Body.taskId -cne $prepared.planId -or $accepted.Body.state -cne 'running' -or $accepted.Body.statusUrl -cne "/api/v1/ecosystem/tasks/$($prepared.planId)") { throw 'Native HTTP upgrade was not admitted.' }
    $facts.nativeHttpAccepted = $accepted.Body
    $duplicate = Api-Request 'POST' '/api/v1/ecosystem/tasks' $body $login.Cookie $login.Body.csrfToken
    if ($duplicate.Status -ne 409) { throw 'A duplicate task was admitted.' }
    if ($CheckTaskList) {
        $reconnected = Login-NativeHttp
        $signedOut = Api-Request 'POST' '/api/v1/auth/logout' '{}' $login.Cookie $login.Body.csrfToken
        $oldList = Api-Request 'GET' '/api/v1/ecosystem/tasks' '' $login.Cookie
        if ($signedOut.Status -ne 200 -or $oldList.Status -ne 401) { throw 'Task discovery did not respect original session revocation.' }
        $login = $reconnected
        $facts.nativeTaskListReconnect = @{login=$reconnected.Status;logout=$signedOut.Status;oldSession=$oldList.Status}
    }
    $deadline = (Get-Date).AddSeconds(240)
    $states = [Collections.Generic.List[string]]::new()
    do {
        $task = Api-Request 'GET' $accepted.Body.statusUrl '' $login.Cookie
        if ($task.Status -ne 200 -or $task.Body.taskId -cne $prepared.planId -or $task.Body.source -cne 'queue') { throw 'Live HTTP task status differs.' }
        $states.Add($task.Body.state)
        if ($CheckTaskList) {
            $list = Api-Request 'GET' '/api/v1/ecosystem/tasks' '' $login.Cookie
            $listed = @($list.Body.queue.tasks | Where-Object taskId -CEQ $prepared.planId)
            if ($list.Status -ne 200 -or $listed.Count -ne 1 -or $listed[0].state -notin @('running','succeeded')) { throw 'The reconnected task collection lost the original operation.' }
            if ($listed[0].state -ceq 'running' -and $null -eq $list.Body.journal.tasks) { $facts.nativeTaskListRunning = $list.Body }
        }
        if ($task.Body.state -eq 'succeeded') { break }
        if ($task.Body.state -ne 'running' -or (Get-Date) -ge $deadline) { throw 'Native HTTP task failed or timed out.' }
        Start-Sleep -Milliseconds 100
    } while ($true)
    $facts.nativeHttpStates = @($states)
    $facts.nativeHttpSucceeded = $task.Body
    if ($CheckTaskList) {
        if (!$facts.Contains('nativeTaskListRunning')) { throw 'Task discovery did not observe work during the locked journal window.' }
        $list = Api-Request 'GET' '/api/v1/ecosystem/tasks' '' $login.Cookie
        if ($list.Status -ne 200 -or @($list.Body.queue.tasks).Count -ne 1 -or $list.Body.queue.tasks[0].state -cne 'succeeded' -or
            @($list.Body.journal.tasks).Count -ne 1 -or $list.Body.journal.tasks[0].state -cne 'succeeded') { throw 'Completed task discovery did not agree with durable history.' }
        $facts.nativeTaskListSucceeded = $list.Body
    }
    $candidate = "/etc/elysium/service-release/rpcd-$release"
    $facts.nativeAfter = Read-NativeRpcd $candidate
    Assert-ApkVersion '2026.07.19~e37ed9d8-r1'
    $facts.phase = 'native-http-committed-reboot'
    $null = Guest 'sync'
    & ssh @sshArgs 'reboot -f' 2>$null | Out-Null
    $facts.bootAfter = Wait-GuestBoot $facts.bootBefore
    Wait-NativeHttp
    $oldSession = Api-Request 'GET' $accepted.Body.statusUrl '' $login.Cookie
    if ($oldSession.Status -ne 401) { throw 'Old session survived server restart.' }
    $login = Login-NativeHttp
    $facts.nativeHttpAfterBoot = Assert-TaskStatus $prepared.planId 'succeeded' 'journal' $login.Cookie
    if ($CheckTaskList) {
        $list = Api-Request 'GET' '/api/v1/ecosystem/tasks' '' $login.Cookie
        if ($list.Status -ne 200 -or $null -eq $list.Body.queue.tasks -or @($list.Body.queue.tasks).Count -ne 0 -or
            @($list.Body.journal.tasks).Count -ne 1 -or $list.Body.journal.tasks[0].taskId -cne $prepared.planId -or
            $list.Body.journal.tasks[0].state -cne 'succeeded') { throw 'Reboot task discovery did not recover the original durable result.' }
        $facts.nativeTaskListAfterBoot = $list.Body
    }
    if ($CheckExecutionCapabilities) {
        $capability = Api-Request 'GET' '/api/v1/ecosystem/capabilities' '' $login.Cookie
        if ($capability.Status -ne 200 -or !$capability.Body.submissionEnabled) { throw 'Configured capabilities did not survive native reboot.' }
        $facts.nativeCapabilitiesAfterBoot = $capability.Body
    }
    $duplicate = Api-Request 'POST' '/api/v1/ecosystem/tasks' $body $login.Cookie $login.Body.csrfToken
    if ($duplicate.Status -ne 409 -or $duplicate.Body.error -cne 'package_task_already_known') { throw 'A durable task was admitted again.' }
    $history = Api-Request 'GET' '/api/v1/ecosystem/transactions' '' $login.Cookie
    $current = Api-Request 'GET' '/api/v1/ecosystem/release' '' $login.Cookie
    if ($history.Status -ne 200 -or @($history.Body.operations).Count -ne 1 -or $history.Body.operations[0].id -cne $prepared.planId -or $history.Body.operations[0].state -cne 'succeeded' -or $current.Status -ne 200 -or $current.Body.activeRelease -cne $release -or $current.Body.pendingRelease) { throw 'Native HTTP durable history differs.' }
    $facts.transactionHistory = $history.Body
    $facts.nativeAfterBoot = Read-NativeRpcd $candidate
    Assert-ApkVersion '2026.07.19~e37ed9d8-r1'
}
function Test-NativeManaged {
    $facts.phase = 'native-managed-provision'
    $packageFiles = Join-Path $root 'platform/openwrt/package/elysiumd/files'
    $managedInit = Join-Path $packageFiles 'elysium-package-rpcd.init'
    $facts.nativeManagedInitSha256 = Digest $managedInit
    Upload $managedInit '/etc/init.d/elysium-package-rpcd' $facts.nativeManagedInitSha256
    $mountScript = @'
#!/bin/sh /etc/rc.common
START=08
start() {
    for disk in /sys/block/vd*; do
        [ "$(cat "$disk/serial" 2>/dev/null)" = ely-service ] || continue
        [ "$(cat "$disk/size" 2>/dev/null)" = 1048576 ] || continue
        root=/root/package-service-tests
        mount -t ext4 -o nosuid,nodev "/dev/${disk##*/}" "$root" || return 1
        return 0
    done
    return 1
}
'@
    $scriptPath = Join-Path $case 'native-test-mount'
    [IO.File]::WriteAllText($scriptPath, $mountScript.Replace("`r`n", "`n") + "`n")
    Upload $scriptPath '/etc/init.d/elysium-native-test-mount' (Digest $scriptPath)
    $null = Guest @'
set -eu
root=/root/package-service-tests
mkdir -p /etc/elysium
chmod 700 /etc/elysium
mkdir -m 700 /etc/elysium/package-transactions /etc/elysium/service-release
cp /tmp/package-review/elysiumd /usr/sbin/elysiumd
chmod 755 /usr/sbin/elysiumd /etc/init.d/elysium-native-test-mount /etc/init.d/elysium-package-rpcd
/etc/init.d/elysium-package-rpcd start
test ! -e /etc/elysium/service-release/activation.json
/etc/init.d/rpcd enabled
uci set elysiumd.main.package_managed_rpcd_enabled=1
uci commit elysiumd
if /etc/init.d/elysium-package-rpcd start > "$root/native-stock-refusal.log" 2>&1; then exit 1; fi
grep -q 'stop and disable the stock rpcd' "$root/native-stock-refusal.log"
test ! -e /etc/elysium/service-release/activation.json
/etc/init.d/rpcd stop
/etc/init.d/rpcd disable
uci set 'rpcd.@rpcd[0].socket=/var/run/ubus.sock'
if /etc/init.d/elysium-package-rpcd start > "$root/native-socket-refusal.log" 2>&1; then exit 1; fi
uci revert rpcd
grep -q 'requires the already migrated local ubus socket' "$root/native-socket-refusal.log"
test ! -e /etc/elysium/service-release/activation.json
/etc/init.d/elysium-native-test-mount enable
/etc/init.d/elysium-package-rpcd enable
/etc/init.d/elysium-package-rpcd start
sync
'@
    $facts.nativeDefaultDisabled = $true
    $facts.nativeStockConflictRefused = $true
    $facts.nativeLegacySocketRefused = $true
    $facts.nativeBefore = Read-NativeRpcd '/sbin/rpcd'
    $facts.nativeConfigBefore = Guest 'sha256sum /etc/config/rpcd | cut -d" " -f1'
    if ($SubmitNativeHttp) { Test-NativeHttp; return }
    if ($InterruptBeforeCommit) {
        $facts.phase = 'native-managed-before-commit'
        $null = Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_NATIVE_INTERRUPTION=1 /root/package-service-probe seed-upgrade-native </dev/null >/root/package-service-tests/native-interruption.log 2>&1 &'
        $facts.nativePending = Wait-GuestEvidence '/root/package-service-tests/native-before-commit.json' 240
        $pending = $facts.nativePending
        if ($pending.state.active -cne 'original' -or $pending.state.pending -cne $release -or
            $pending.migrationAbsent -ne $true -or $pending.installedRpcd -cne '2026.07.19~e37ed9d8-r1' -or
            $pending.taskId -cne "tx-$($pending.state.transaction.admitted.workload.planSha256)") { throw 'Unexpected native interruption window.' }
        Assert-ApkVersion '2026.07.19~e37ed9d8-r1'
        $facts.phase = 'native-managed-interrupted-reboot'
        $null = Guest 'sync'
        & ssh @sshArgs 'reboot -f' 2>$null | Out-Null
        $facts.bootAfter = Wait-GuestBoot $facts.bootBefore
        $facts.nativeAfterBoot = Read-NativeRpcd '/sbin/rpcd'
        Assert-ApkVersion '2026.06.04~28faf640-r1'
        if ((Guest 'sha256sum /etc/config/rpcd | cut -d" " -f1') -cne $facts.nativeConfigBefore) { throw 'Native recovery changed the original system configuration.' }
        $facts.releaseApiAfterBoot = Check-Release-Api 'original' $null
        $id = $pending.taskId
        if ($facts.transactionHistory.operations[0].id -cne $id) { throw 'Native recovered task identity differs.' }
        $journalRoot = "/etc/elysium/package-transactions/$id"
        $recovery = Guest "cat '$journalRoot/004.json'" | ConvertFrom-Json
        $terminal = Guest "cat '$journalRoot/005.json'" | ConvertFrom-Json
        if ($recovery.record.state -cne 'recoveryRequired' -or $terminal.record.state -cne 'rolledBack' -or
            $terminal.record.previousDigest -cne $recovery.digest -or $terminal.record.afterFingerprint -cne $pending.state.transaction.admitted.plan.beforeFingerprint -or
            $terminal.record.workload.runId -cne $pending.state.transaction.admitted.workload.runId) { throw 'Native recovery journal does not match the original task.' }
        $facts.nativeRecoveredTransaction = $terminal
        return
    }
    $facts.phase = 'native-managed-reviewed-upgrade'
    $output = (& ssh @sshArgs 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe seed-upgrade-native' 2>&1 | Out-String).Trim()
    $probeExit = $LASTEXITCODE
    Set-Content -LiteralPath "$case/probe.log" -Value $output -Encoding utf8NoBOM
    if ($probeExit) { throw "Native task probe failed with exit $probeExit." }
    $facts.nativeTask = $output | ConvertFrom-Json
    $task = $facts.nativeTask
    if ($task.status -cne 'PASS' -or $task.task.state -cne 'succeeded' -or $task.task.transaction.revision -ne 4 -or
        $task.workerPid -eq $task.dispatcherPid -or $task.runningObserved -ne $true -or
        $task.receiptMatchesJournal -ne $true -or $task.migrationAlreadyApplied -ne $true -or $task.productSha256 -cne $facts.productSha256) { throw 'Native task evidence differs.' }
    $candidate = "/etc/elysium/service-release/rpcd-$release"
    $facts.nativeAfter = Read-NativeRpcd $candidate
    $null = Guest "test ! -e '/proc/$($task.workerPid)'"
    Assert-ApkVersion '2026.07.19~e37ed9d8-r1'
    $facts.releaseApiCommitted = Check-Release-Api $release $null
    $facts.phase = 'native-managed-reboot'
    & ssh @sshArgs 'reboot -f' 2>$null | Out-Null
    $facts.bootAfter = Wait-GuestBoot $facts.bootBefore
    $facts.nativeAfterBoot = Read-NativeRpcd $candidate
    Assert-ApkVersion '2026.07.19~e37ed9d8-r1'
    $facts.releaseApiAfterBoot = Check-Release-Api $release $null
    if ($facts.transactionHistory.operations[0].id -cne $task.task.taskId) { throw 'Native task identity changed after reboot.' }
}
function Restart-And-Read([string]$ExpectedActive, [string]$ExpectedMarker) {
    $releaseRoot = '/root/package-service-tests/rpcd-release'
    $facts.phase = 'forced-restart-and-boot-recovery'
    & ssh @sshArgs 'reboot -f' 2>$null | Out-Null
    $facts.bootAfter = Wait-GuestBoot $facts.bootBefore
    $facts.bootRecovery = Wait-GuestEvidence "$releaseRoot/boot-recovery.json" 80
    $recovered = $facts.bootRecovery
    if ($recovered.bootId -cne $facts.bootAfter -or $recovered.state.active -cne $ExpectedActive -or $null -ne $recovered.state.pending -or
        $recovered.originalConfigAndData -ne $true -or $recovered.candidateWritesIsolated -ne $true) { throw 'Unexpected boot recovery evidence.' }
    if ($ExpectedActive -ceq 'original') {
        if ($recovered.originalServing -ne $true) { throw 'Original service did not recover.' }
    } elseif ($recovered.committedServing -ne $true -or $recovered.runningExecutableSha256 -cne $payload.sha256 -or
        $recovered.runningModuleSha256 -cne $module.sha256) { throw 'Committed signed service did not resume.' }
    foreach ($name in @('rpcd','elysium_sample')) {
        if ((Read-Marker $name) -cne $ExpectedMarker) { throw 'Unexpected UCI data after boot.' }
    }
    if ($CommitApkRecords) {
        $expected = if ($ExpectedActive -ceq 'original') { '2026.06.04~28faf640-r1' } else { '2026.07.19~e37ed9d8-r1' }
        Assert-ApkVersion $expected
        if ($recovered.apkAccounting -ne $true -or $recovered.installedRpcd -cne $expected -or
            $recovered.migrationConsumedOrRolledBack -ne $true) { throw 'Recovered APK state differs from selected service.' }
        $facts.apkVersionAfterBoot = $expected
        if ($ExpectedActive -ceq 'original' -and $recovered.uncommittedMigrationExcluded -ne $true) {
            throw 'Pending migration isolation was not verified.'
        }
    }
    if ($FinalizeTransactions) {
        $expectedState = if ($ExpectedActive -ceq 'original') { 'rolledBack' } else { 'succeeded' }
        if ($recovered.transactionFinalized -ne $true -or $recovered.transaction.state -cne $expectedState -or
            $recovered.idempotentFinalization -ne $true) { throw 'Boot transaction did not finalize.' }
        if ($ExpectedActive -ceq 'original' -and $recovered.transaction.revision -ne 5) { throw 'Startup recovery did not finalize its fifth generation.' }
        if (($DispatchTask -or $DispatchQueue) -and $InterruptBeforeCommit) {
            $admitted = $facts.beforeCommit.state.transaction.admitted
            $planSha = $admitted.workload.planSha256
            if ($planSha -notmatch '^[a-f0-9]{64}$' -or $admitted.state -cne 'applying' -or
                $recovered.transaction.workload.runId -cne $admitted.workload.runId -or
                $recovered.transaction.afterFingerprint -cne $admitted.plan.beforeFingerprint) { throw 'Interrupted task recovered a different transaction.' }
            $journalRoot = "/root/package-service-tests/journal/tx-$planSha"
            $pending = Guest "cat '$journalRoot/004.json'" | ConvertFrom-Json
            $terminal = Guest "cat '$journalRoot/005.json'" | ConvertFrom-Json
            $null = Guest 'test ! -e /root/package-service-tests/package-task.json'
            if ($pending.record.state -cne 'recoveryRequired' -or $terminal.record.previousDigest -cne $pending.digest -or
                $terminal.record.state -cne 'rolledBack') { throw 'Interrupted task journal did not finish via recovery.' }
            $facts.interruptedTask = [ordered]@{ planId="tx-$planSha"; runId=$admitted.workload.runId; completionReceiptAbsent=$true; recoveredRecordSha256=$terminal.digest }
            if ($DispatchQueue) {
                $running = Guest 'cat /root/package-service-tests/queue-running.json' | ConvertFrom-Json
                $worker = Guest 'cat /root/package-service-tests/worker-process.json' | ConvertFrom-Json
                if ($running.status.state -cne 'running' -or $running.status.taskId -cne "tx-$planSha" -or
                    $running.workerPid -ne $worker.pid -or $running.parentPid -ne $worker.parentPid -or $worker.pid -eq $worker.parentPid) {
                    throw 'Interrupted operation was not observed in the independent worker.'
                }
                $facts.interruptedTask.queue = $running
            }
        }
    }
    if ($CheckReleaseApi) {
        $facts.releaseApiAfterBoot = Check-Release-Api $ExpectedActive $null
    }
    $null = Guest "touch '$releaseRoot/boot-probe-done'"
    $facts.independentUciReadAfterBoot = $true
}

$facts = [ordered]@{ status='FAILED'; phase='format'; baseBefore=(Digest $image); productSha256=(Digest $product); probeSha256=(Digest $probe) }
if ($CheckReleaseApi) { $facts.releaseApiChecks = [Collections.Generic.List[object]]::new() }
$vm = $null
try {
    $file = [IO.File]::Open($disk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $file.SetLength(512MB) } finally { $file.Dispose() }
    $linuxDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($disk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -or !$linuxDisk.StartsWith('/mnt/')) { throw 'Cannot resolve the disposable disk.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-service $linuxDisk
    if ($LASTEXITCODE) { throw 'Could not format the disposable disk.' }
    $facts.phase = 'boot'
    $arguments = @('-name','Elysium-Signed-Rpcd-Activation','-machine','q35','-m','2048','-smp','2',
        '-drive',"if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
        '-drive',"file=$image,format=raw,if=virtio,snapshot=on",'-display','none','-monitor','none',
        '-serial',"file:$case/serial.log",'-drive',"file=$disk,format=raw,if=none,id=service-tests",
        '-device','virtio-blk-pci,drive=service-tests,serial=ely-service') + @($topology.QemuArguments)
    $quoted = $arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }
    $vm = Start-Process -FilePath $runtime.Qemu -ArgumentList ($quoted -join ' ') -RedirectStandardError "$case/qemu-error.log" -WindowStyle Hidden -PassThru
    $facts.bootBefore = Wait-GuestBoot
    $facts.phase = 'upload'
    $device = Guest 'for disk in /sys/block/vd*; do if [ "$(cat "$disk/serial" 2>/dev/null)" = ely-service ] && [ "$(cat "$disk/size")" = 1048576 ]; then basename "$disk"; fi; done'
    if ($device -notmatch '^vd[a-z]+$') { throw 'Disposable service disk identity is ambiguous or missing.' }
    $null = Guest "set -eu; mkdir -m 700 /tmp/package-review /root/package-artifact-cache /root/package-service-tests; mount -t ext4 -o nosuid,nodev /dev/$device /root/package-service-tests; chmod 700 /root/package-service-tests"
    Upload $product '/tmp/package-review/elysiumd' $facts.productSha256
    Upload $probe '/root/package-service-probe' $facts.probeSha256
    $null = Guest 'chmod 700 /tmp/package-review/elysiumd /root/package-service-probe'
    if ($CheckBusinessHealth) {
        $OrdinaryConsumerDirectory = (Resolve-Path -LiteralPath $OrdinaryConsumerDirectory).ProviderPath
        $consumer = Get-Content -LiteralPath (Join-Path $OrdinaryConsumerDirectory 'consumer.json') -Raw | ConvertFrom-Json
        if ($consumer.schemaVersion -ne 1 -or $consumer.program -cne 'ordinary-library-consumer' -or
            $consumer.programBytes -gt 65536 -or $consumer.programSha256 -cnotmatch '^[0-9a-f]{64}$' -or
            $consumer.sourceSha256 -cne (Digest (Join-Path $root 'tests/ordinary-library-consumer.c'))) { throw 'Invalid native business consumer.' }
        $facts.consumer = $consumer
        $facts.businessFailure = [bool]$FailBusinessHealth
        $facts.fileFinalization = [bool]$FinalizeFileTransaction
        $facts.fileCommitInterrupted = [bool]$InterruptFileCommit
        $facts.restartBootFileRecovery = [bool]$RestartBootFileRecovery
        $facts.bootFileRollback = [bool]$BootFileRollback
        Upload (Join-Path $OrdinaryConsumerDirectory $consumer.program) '/root/ordinary-library-consumer' $consumer.programSha256
        $null = Guest 'chmod 700 /root/ordinary-library-consumer'
    }
    if ($CheckReleaseApi) {
        $null = Guest 'cp /tmp/package-review/elysiumd /root/package-service-tests/status-product; chmod 700 /root/package-service-tests/status-product'
        $packageFiles = Join-Path $root 'platform/openwrt/package/elysiumd/files'
        $init = Join-Path $packageFiles 'elysiumd.init'
        $config = Join-Path $packageFiles 'elysiumd.config'
        $facts.nativeInitSha256 = Digest $init
        $facts.nativeConfigSha256 = Digest $config
        Upload $init '/etc/init.d/elysiumd' $facts.nativeInitSha256
        Upload $config '/etc/config/elysiumd' $facts.nativeConfigSha256
    }
    foreach ($repo in $catalog.repositories) {
        if ($repo.id -notmatch '^[a-z]+$') { throw 'Invalid repository identity.' }
        $directory = "/var/lib/elysium/package-catalog/$($repo.id)"
        $null = Guest "mkdir -p '$directory'"
        Upload (Join-Path $inputs "indexes/$($repo.index.localFilename)") "$directory/packages.adb" $repo.index.sha256
    }
    if ($nativeProduct) {
        Test-NativeModuleBoot
    } elseif ($fixture) {
        Test-OrdinaryFiles
    } else {
    foreach ($item in $upgrade) {
        Upload (Join-Path $inputs "packages/$($item.filename)") "/root/package-artifact-cache/$($item.filename)" $item.sha256
    }
    $facts.phase = 'seed-signed-retained-module'
    $facts.seed = Guest "set -eu; cp '/root/package-artifact-cache/$($signedModule.filename)' '/var/lib/elysium/package-catalog/base/$($signedModule.filename)'; apk --no-network --no-cache --repositories-file /dev/null --keys-dir /etc/apk/keys --repository /var/lib/elysium/package-catalog/base/packages.adb add -- 'rpcd-mod-ucode=$($signedModule.version)'; apk info -v rpcd rpcd-mod-ucode"
    if ($CommitApkRecords) {
        Assert-ApkVersion '2026.06.04~28faf640-r1'
        $facts.apkAccounting = $true
    }
    $apkEnvironment = if ($CommitApkRecords) { 'ELYSIUM_RPCD_APK_STATE=1 ' } else { '' }
    if ($FinalizeTransactions) { $apkEnvironment += 'ELYSIUM_RPCD_FINALIZE=1 ' }
    if ($FailCandidateHealth) { $apkEnvironment += 'ELYSIUM_RPCD_FAIL_HEALTH=1 ' }
    if ($CheckTaskApi) { $apkEnvironment += 'ELYSIUM_RPCD_TASK_STATUS_API=1 ' }
    $probeCommand = if ($DispatchQueue) { 'seed-upgrade-queue' } elseif ($DispatchTask) { 'seed-upgrade-task' } else { 'seed-upgrade-activate' }
    if ($wantsReboot -and !$NativeManaged) {
        $facts.phase = 'provision-boot-recovery'
        $bootScript = @'
#!/bin/sh /etc/rc.common
START=96
start() {
    for disk in /sys/block/vd*; do
        [ "$(cat "$disk/serial" 2>/dev/null)" = ely-service ] || continue
        [ "$(cat "$disk/size")" = 1048576 ] || continue
        root=/root/package-service-tests
        mount -t ext4 -o nosuid,nodev "/dev/${disk##*/}" "$root" || return 1
        chmod 700 "$root" || return 1
        ELYSIUM_ISOLATION_GUEST=disposable-qemu "$root/boot-probe" recover-upgrade-activation </dev/null >"$root/reboot-recovery.log" 2>&1 &
        return 0
    done
    return 1
}
'@
        if ($RestartCommittedRelease) { $bootScript = $bootScript.Replace('recover-upgrade-activation','resume-upgrade-activation') }
        if ($CommitApkRecords -and $InterruptBeforeCommit) {
            $waitForRecovery = @'
        recovery_pid=$!
        for attempt in $(seq 1 100); do
            [ -s "$root/rpcd-release/boot-recovery.json" ] && return 0
            kill -0 "$recovery_pid" 2>/dev/null || return 1
            sleep 0.1
        done
        return 1
'@
            $bootScript = $bootScript.Replace('START=96','START=09').Replace('        return 0', $waitForRecovery)
        }
        $scriptPath = Join-Path $case 'boot-recovery'
        [IO.File]::WriteAllText($scriptPath, $bootScript.Replace("`r`n", "`n") + "`n")
        Upload $scriptPath '/etc/init.d/elysium-rpcd-trial-recovery' (Digest $scriptPath)
        $null = Guest 'set -eu; cp /root/package-service-probe /root/package-service-tests/boot-probe; chmod 700 /root/package-service-tests/boot-probe; chmod 755 /etc/init.d/elysium-rpcd-trial-recovery; /etc/init.d/elysium-rpcd-trial-recovery enable; sync'
    }
    if ($NativeManaged) {
        Test-NativeManaged
    } elseif ($InterruptBeforeCommit) {
        $facts.phase = 'signed-upgrade-before-commit'
        $null = Guest ($apkEnvironment + "ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_RPCD_RESTART_TRIAL=1 /root/package-service-probe $probeCommand </dev/null >/root/package-service-tests/reboot-trial.log 2>&1 &")
        $releaseRoot = '/root/package-service-tests/rpcd-release'
        $facts.beforeCommit = Wait-GuestEvidence "$releaseRoot/before-commit.json" 240
        if ($facts.beforeCommit.bootId -cne $facts.bootBefore -or $facts.beforeCommit.state.active -cne 'original' -or
            $facts.beforeCommit.state.pending -cne $release -or $facts.beforeCommit.candidateServing -ne $true) { throw 'Signed candidate did not reach the durable pending state.' }
        foreach ($name in @('rpcd','elysium_sample')) {
            if ((Read-Marker $name) -cne 'interrupted') { throw 'Candidate RPC did not serve the pending data.' }
        }
        if ($CommitApkRecords) {
            Assert-ApkVersion '2026.07.19~e37ed9d8-r1'
            if ($facts.beforeCommit.apkAccounting -ne $true) { throw 'No joint APK switch reached pending state.' }
            $facts.apkVersionBeforeCommit = '2026.07.19~e37ed9d8-r1'
        }
        if ($CheckReleaseApi -and !$FinalizeTransactions) {
            $facts.releaseApiBeforeCommit = Check-Release-Api 'original' $release
        }
        if ($CheckTaskApi) {
            Check-Running-TaskApi "tx-$($facts.beforeCommit.state.transaction.admitted.workload.planSha256)"
        }
        Restart-And-Read 'original' 'baseline'
    } else {
        $facts.phase = 'signed-upgrade-rollback-and-switch'
        $output = (& ssh @sshArgs ($apkEnvironment + "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe $probeCommand") 2>&1 | Out-String).Trim()
        $probeExit = $LASTEXITCODE
        Set-Content -LiteralPath "$case/probe.log" -Value $output -Encoding utf8NoBOM
        if ($probeExit) {
            $diagnostics = @('upgrade-parent-output.json','upgrade-trust-diagnostic.json','seed-proof.json')
            if ($DispatchQueue) { $diagnostics += @('queue-running.json','worker-process.json') }
            foreach ($name in $diagnostics) {
                & scp @scpArgs "root@127.0.0.1:/root/package-service-tests/$name" "$case/$name" 2>$null
            }
            throw "Guest probe failed with exit $probeExit."
        }
        $facts.guest = $output | ConvertFrom-Json
        $proof = $facts.guest.signedActivation
        if ($DispatchQueue) {
            $task = $facts.guest.packageTask
            $expectedTaskState = if ($FailCandidateHealth) { 'rolledBack' } else { 'succeeded' }
            if ($task.state -cne $expectedTaskState -or $task.taskId -notmatch '^tx-[a-f0-9]{64}$' -or
                $task.taskId -cne "tx-$($proof.transaction.workload.planSha256)" -or $task.transaction.state -cne $expectedTaskState -or
                $facts.guest.queueRunningObserved -ne $true -or $facts.guest.workerPid -eq $facts.guest.dispatcherPid -or
                $facts.guest.checks.defaultPackageWriteRefused -ne $true -or $facts.guest.checks.logoutBeforeInitiationRefused -ne $true -or
                $facts.guest.checks.logoutAfterInitiationDoesNotCancel -ne $true -or $facts.guest.checks.staleReviewRefusedBeforePrepared -ne $true -or
                $facts.guest.checks.unsupportedActiveActionRefused -ne $true) { throw 'Queued task authorization, state or worker identity differs.' }
            $journal = Guest "cat '/root/package-service-tests/journal/$($task.taskId)/004.json'" | ConvertFrom-Json
            if ($journal.digest -cne $task.transaction.recordSha256 -or $journal.record.state -cne $expectedTaskState) { throw 'Queue terminal differs from the durable journal.' }
        } elseif ($DispatchTask) {
            $task = $facts.guest.packageTask
            $expectedTaskState = if ($FailCandidateHealth) { 'rolledBack' } else { 'succeeded' }
            if ($task.state -cne $expectedTaskState -or $task.taskId -cne $task.planId -or
                $task.planId -notmatch '^tx-[a-f0-9]{64}$' -or $task.planId -cne "tx-$($proof.transaction.workload.planSha256)" -or
                $task.candidate.workload.planSha256 -cne $proof.transaction.workload.planSha256) { throw 'Shared task result identity differs.' }
            if ($task.transactionFinalized -ne $true -or $task.transaction.state -cne $expectedTaskState -or
                $task.candidate.transactionFinalized -ne $false -or $task.readOnly -ne $true -or $task.canExecute -ne $false -or
                $facts.guest.checks.defaultPackageWriteRefused -ne $true -or $facts.guest.checks.logoutBeforeInitiationRefused -ne $true -or $facts.guest.checks.logoutAfterInitiationDoesNotCancel -ne $true -or
                $facts.guest.checks.staleReviewRefusedBeforePrepared -ne $true -or $facts.guest.checks.unsupportedActiveActionRefused -ne $true) { throw 'Shared task authorization or outcome differs.' }
            $journal = Guest "cat '/root/package-service-tests/journal/$($task.planId)/004.json'" | ConvertFrom-Json
            if ($journal.digest -cne $task.transaction.recordSha256 -or $journal.record.state -cne $expectedTaskState) { throw 'Task receipt differs from the actual terminal journal.' }
        }
        $nativeStateCheck = if ($CommitApkRecords) { $facts.guest.checks.candidatePreparationKeptNativeState } else { $facts.guest.checks.packageStateUnchanged }
        if ($FinalizeTransactions) {
            $expectedState = if ($FailCandidateHealth) { 'rolledBack' } else { 'succeeded' }
            if ($facts.guest.status -cne 'PASS' -or $facts.guest.transactionFinalized -ne $true -or
                $proof.transaction.state -cne $expectedState -or $proof.transaction.revision -ne 4 -or
                $proof.idempotentFinalization -ne $true -or $nativeStateCheck -ne $true -or
                $facts.guest.checks.sourceConfigurationRestored -ne $true) { throw 'Transaction finalization evidence differs.' }
            if ($FailCandidateHealth) {
                if ($proof.rollbackConfigAndData -ne $true -or $proof.terminalReuseRefused -ne $true -or
                    $proof.transaction.afterFingerprint -cne $proof.transaction.plan.beforeFingerprint) { throw 'Rollback finalization differs.' }
            } elseif ($proof.unhealthyFinalizationRefused -ne $true -or $proof.runningExecutableSha256 -cne $payload.sha256 -or
                $proof.runningModuleSha256 -cne $module.sha256) { throw 'Successful service was not independently verified.' }
        } elseif ($facts.guest.status -cne 'PASS' -or $facts.guest.checks.actualSignedUpgrade -ne $true -or
            $nativeStateCheck -ne $true -or $facts.guest.checks.sourceConfigurationRestored -ne $true -or
            $proof.release -cne $release -or $proof.runningExecutableSha256 -cne $payload.sha256 -or
            $proof.runningModuleSha256 -cne $module.sha256 -or $proof.rollbackConfigAndData -ne $true -or
            $proof.cleanStateOnRetry -ne $true -or $proof.committedConfigAndDataOnRestart -ne $true -or
            $proof.privateRpcdSessionCall -ne $true -or $proof.candidateExecutableInodeVerified -ne $true -or
            $proof.rollbackOriginalSessionCall -ne $true -or $proof.activationPersisted -ne $true) { throw 'Unexpected signed activation evidence.' }
        if ($CommitApkRecords) {
            $expectedVersion = if ($FailCandidateHealth) { '2026.06.04~28faf640-r1' } else { '2026.07.19~e37ed9d8-r1' }
            Assert-ApkVersion $expectedVersion
            if ($proof.apkAccounting -ne $true -or $facts.guest.checks.activeApkCommitted -ne (!$FailCandidateHealth)) { throw 'Joint APK state was not verified.' }
            $facts.apkVersionCommitted = $expectedVersion
        }
        if ($CheckReleaseApi) {
            $facts.releaseApiCommitted = Check-Release-Api $(if ($FailCandidateHealth) { 'original' } else { $release }) $null
        }
        if ($RestartCommittedRelease) {
            $facts.committedBeforeBoot = Guest 'cat /root/package-service-tests/rpcd-release/committed.json' | ConvertFrom-Json
            if ($facts.committedBeforeBoot.state.active -cne $release -or $null -ne $facts.committedBeforeBoot.state.pending -or
                $facts.committedBeforeBoot.bootId -cne $facts.bootBefore) { throw 'Expected a committed signed release before reboot.' }
            Restart-And-Read $release 'committed'
        }
    }
    }
    $facts.status = 'PASS'
} catch {
    $facts.error = ($_ | Out-String).Trim()
    if ($fixture -and $vm -and !$vm.HasExited) {
        foreach ($name in @('ordinary-preflight.json','ordinary-prepared.json','ordinary-file-binding.json','ordinary-file-outcome.json','ordinary-proof.json','ordinary-bound-applied.json','ordinary-bound-proof.json','ordinary-business-failure.json','ordinary-finalization-seed.json','ordinary-finalization-proof.json','ordinary-boot-seed.json','ordinary-boot-recovered.json','ordinary-boot-dependent.json','ordinary-boot-recovery.log','ordinary-boot-consumer.log','native-module-preflight.json','native-module-prepared.json','native-module-boot-seed.json','native-module-boot-proof.json')) {
            & scp @scpArgs "root@127.0.0.1:/root/package-service-tests/$name" "$case/$name" 2>$null
        }
    }
    if ($wantsReboot -and $vm -and !$vm.HasExited) {
        $diagnostics = @('reboot-trial.log','reboot-recovery.log','upgrade-parent-output.json','status-api.log')
        if ($NativeManaged) {
            $diagnostics += @('native-stock-refusal.log','native-socket-refusal.log','native-task.json','native-interruption.log','native-before-commit.json')
            try {
                $nativeDiagnostics = Guest 'ubus call service list ''{"name":"elysium-rpcd","verbose":true}''; logread -e elysiumd; ls -l /etc/elysium/service-release /etc/elysium/package-transactions/tx-*/ 2>/dev/null; cat /sys/fs/cgroup/elysium-rpcd/cgroup.events 2>/dev/null; true'
                Set-Content -LiteralPath "$case/native-managed-diagnostic.log" -Value $nativeDiagnostics -Encoding utf8NoBOM
            } catch {}
        }
        foreach ($name in $diagnostics) {
            & scp @scpArgs "root@127.0.0.1:/root/package-service-tests/$name" "$case/$name" 2>$null
        }
    }
} finally {
    if ($vm -and !$vm.HasExited) { $vm.Kill(); $vm.WaitForExit() }
    $facts.baseAfter = Digest $image
    if ($facts.baseBefore -cne $facts.baseAfter) {
        $facts.status = 'FAILED'
        $facts.error = 'The base image changed.'
    }
    $facts | ConvertTo-Json -Depth 35 | Set-Content -LiteralPath "$case/result.json" -Encoding utf8NoBOM
    Write-Output $case
}
if ($facts.status -cne 'PASS') { throw $facts.error }
