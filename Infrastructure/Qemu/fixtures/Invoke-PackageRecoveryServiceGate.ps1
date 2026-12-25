# Called only by the isolated deployment harness after authenticated login.
# Reuses its SSH/HTTP functions and returns the replacement session after restarts.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$ProjectRoot,
  [Parameter(Mandatory)][string]$EvidenceDirectory,
  [Parameter(Mandatory)][string]$Prefix,
  [Parameter(Mandatory)][string]$Cookie,
  [Parameter(Mandatory)][string]$CsrfToken
)
$ErrorActionPreference = 'Stop'
$recoveryEvidence = Join-Path $EvidenceDirectory "$Prefix-recovery"
[IO.Directory]::CreateDirectory($recoveryEvidence) | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false)
$facts = [ordered]@{}

function Send-RecoveryFixture([string]$Local, [string]$Remote) {
  & scp @scpArguments $Local "root@127.0.0.1:$Remote" 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Recovery fixture upload failed.' }
}
function Read-RecoveryStatus([string]$Name) {
  $response = Invoke-Http -Method GET -Path '/api/v1/ecosystem/recovery' -Cookie $Cookie
  [IO.File]::WriteAllText("$recoveryEvidence/$Name.json", ($response.Body | ConvertTo-Json -Depth 5), $utf8)
  if ($response.Status -ne 200 -or $response.Body.transactions -ne 2 -or $response.Body.cancelled -ne 1 -or $response.Body.recoveryRequired -ne 1 -or $response.Body.incomplete -ne 0 -or $response.Body.canExecute -ne $false) {
    throw "Packaged recovery status invalid: $Name"
  }
}
function Read-PrivateWorkloadRoot {
  $metadata = (Invoke-Guest -Command 'ls -ldni /sys/fs/cgroup/elysium-packages') -split '\s+'
  if ($metadata.Count -lt 6 -or $metadata[0] -notmatch '^[0-9]+$' -or $metadata[1] -ne 'drwx------' -or $metadata[3] -ne '0') { throw 'Workload root is not owned by root with mode 0700.' }
  if ((Invoke-Guest -Command 'cat /sys/fs/cgroup/elysium-packages/cgroup.subtree_control').Length -ne 0) { throw 'Startup enabled workload controllers.' }
  return $metadata[0]
}
function New-RecoverySession {
  $body = '{"username":"Elysium","password":"Elysium-Qemu-Stage1!"}'
  $response = Invoke-Http -Method POST -Path '/api/v1/auth/login' -Body $body -ContentType 'application/json' -Origin 'http://127.0.0.1'
  $match = [regex]::Match($response.Raw, '(?im)^Set-Cookie:\s*(elysium_session=[A-Za-z0-9_-]{43});')
  if ($response.Status -ne 200 -or !$match.Success) { throw 'Packaged recovery login failed.' }
  [pscustomobject]@{ Cookie=$match.Groups[1].Value; CsrfToken=$response.Body.csrfToken }
}

$before = Invoke-Guest -Command 'sha256sum /lib/apk/db/installed /lib/apk/db/scripts.tar.gz /lib/apk/db/triggers /etc/apk/world /etc/config/network /etc/config/firewall'
if ((Invoke-Guest -Command 'uci -q get elysiumd.main.package_recovery_enabled') -ne '0') { throw 'Recovery is not disabled by default.' }
$directoryMetadata = (Invoke-Guest -Command 'ls -ldn /etc/elysium/package-transactions') -split '\s+'
if ($directoryMetadata[0] -ne 'drwx------' -or $directoryMetadata[2] -ne '0') { throw 'Package recipe did not provision private persistent history.' }
$disabled = Invoke-Http -Method GET -Path '/api/v1/ecosystem/recovery' -Cookie $Cookie
if ($disabled.Status -ne 503 -or $disabled.Body.error -ne 'package_recovery_unconfigured') { throw 'Unconfigured recovery pretended to have empty history.' }
if ((Invoke-Guest -Command 'uci -q get elysiumd.main.package_workload_recovery_enabled') -ne '0') { throw 'Workload recovery is not disabled by default.' }
$null = Invoke-Guest -Command 'test ! -e /sys/fs/cgroup/elysium-packages'
$controllersBefore = Invoke-Guest -Command 'cat /sys/fs/cgroup/cgroup.subtree_control'
$refused = Invoke-Guest -Command "uci set elysiumd.main.package_workload_recovery_enabled='1'; uci set elysiumd.main.package_recovery_enabled='0'; uci commit elysiumd; /etc/init.d/elysiumd restart >/tmp/workload-no-journal.log 2>&1 || true; sleep 1; ! pidof elysiumd >/dev/null 2>&1 && test ! -e /sys/fs/cgroup/elysium-packages && echo refused"
if ($refused -ne 'refused') { throw 'Workload recovery bypassed journal configuration.' }
$facts.workloadDefaultOff = $true
$facts.workloadRequiresJournal = $true
$facts.defaultOff503 = $true
$facts.provisionedMode = '0700'
$facts.provisionedOwner = 'root'

# Isolate the recovery authentication guard from the existing network guard.
$refused = Invoke-Guest -Command "uci set elysiumd.main.network_gateway_enabled='0'; uci set elysiumd.main.package_recovery_enabled='1'; uci set elysiumd.main.authentication_enabled='0'; uci commit elysiumd; /etc/init.d/elysiumd restart >/tmp/recovery-no-auth.log 2>&1 || true; sleep 1; ! pidof elysiumd >/dev/null 2>&1 && echo refused"
if ($refused -ne 'refused') { throw 'Recovery started without authentication when the network gateway was disabled.' }
$null = Invoke-Guest -Command 'test ! -e /sys/fs/cgroup/elysium-packages'
$facts.recoveryAuthenticationRequired = $true
$null = Invoke-Guest -Command '/etc/init.d/elysiumd stop; mkdir -m 700 /root/recovery-service-fixture'
$plan = [ordered]@{ action='install'; package='recovery-test'; beforeFingerprint=('c' * 64); changes=@([ordered]@{action='install'; package='recovery-test'; fromVersion=$null; toVersion='1-r1'}) }
[IO.File]::WriteAllText("$recoveryEvidence/plan.json", ($plan | ConvertTo-Json -Depth 5), $utf8)
$probe = Join-Path $ProjectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-coordinator-probe'
Copy-Item -LiteralPath $probe -Destination "$recoveryEvidence/probe"
$probeHash = (Get-FileHash -LiteralPath "$recoveryEvidence/probe" -Algorithm SHA256).Hash.ToLowerInvariant()
Send-RecoveryFixture "$recoveryEvidence/probe" '/root/recovery-service-fixture/probe'
Send-RecoveryFixture "$recoveryEvidence/plan.json" '/root/recovery-service-fixture/plan.json'
if ((Get-GuestHash -Path '/root/recovery-service-fixture/probe') -ne $probeHash) { throw 'Recovery probe upload mismatch.' }
$null = Invoke-Guest -Command 'chmod 700 /root/recovery-service-fixture/probe; /root/recovery-service-fixture/probe seed-provisioned /etc/elysium/package-transactions /root/recovery-service-fixture'
$null = Invoke-Guest -Command "uci set elysiumd.main.authentication_enabled='1'; uci commit elysiumd; /etc/init.d/elysiumd start"
Start-Sleep -Seconds 1
$session = New-RecoverySession
$Cookie=$session.Cookie; $CsrfToken=$session.CsrfToken
Read-RecoveryStatus 'package-recovery-startup'
$serviceJson = Invoke-Guest -Command 'ubus call service list ''{"name":"elysiumd"}'''
[IO.File]::WriteAllText("$recoveryEvidence/procd-startup.json", $serviceJson, $utf8)
$instances = @(($serviceJson | ConvertFrom-Json).elysiumd.instances.PSObject.Properties.Value)
if ($instances.Count -ne 1 -or !$instances[0].running -or $instances[0].command[0] -ne '/usr/sbin/elysiumd' -or $instances[0].env.ELYSIUMD_PACKAGE_JOURNAL_ROOT -ne '/etc/elysium/package-transactions') { throw 'procd did not apply the packaged recovery environment.' }
if ($instances[0].env.ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY -ne '1') { throw 'procd omitted explicit workload recovery.' }
$null = Read-PrivateWorkloadRoot
$rootIdentity = Read-PrivateWorkloadRoot
$facts.privateWorkloadRootProvisioned = $true
$facts.procdEnvironmentVerified = $true
$facts.probeSha256 = $probeHash
$null = Invoke-Guest -Command '/root/recovery-service-fixture/probe locked /etc/elysium/package-transactions /root/recovery-service-fixture; test $? -eq 77'
$history = Invoke-Guest -Command 'find /etc/elysium/package-transactions -type f -exec sha256sum {} \; | sort'
$write = Invoke-Http -Method POST -Path '/api/v1/ecosystem/recovery' -Body '{}' -ContentType 'application/json' -Cookie $Cookie -CsrfToken $CsrfToken -Origin 'http://127.0.0.1'
if ($write.Status -ne 405) { throw 'Recovery endpoint accepted a write.' }
$null = Invoke-Guest -Command '/etc/init.d/elysiumd restart'
Start-Sleep -Seconds 1
$session = New-RecoverySession
$Cookie=$session.Cookie; $CsrfToken=$session.CsrfToken
Read-RecoveryStatus 'package-recovery-restart'
if ((Read-PrivateWorkloadRoot) -ne $rootIdentity) { throw 'Service restart replaced workload root.' }

$contract = (& node (Join-Path $ProjectRoot 'tests/Validate-PackageRecovery.mjs') $recoveryEvidence) -join "`n"
if ($LASTEXITCODE -ne 0) { throw 'Packaged recovery violates public contract.' }
$facts.contract = $contract | ConvertFrom-Json

$oldBoot = Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id'
$null = Invoke-Guest -Command '/etc/init.d/elysiumd enable'
& ssh @sshArguments 'reboot' 2>$null
Start-Sleep -Seconds 3
$deadline = (Get-Date).AddSeconds(120)
do {
  $newBoot = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
  if ($LASTEXITCODE -eq 0 -and $newBoot -and $newBoot -ne $oldBoot) { break }
  Start-Sleep -Milliseconds 500
} while ((Get-Date) -lt $deadline)
if (!$newBoot -or $newBoot -eq $oldBoot) { throw 'Packaged recovery did not survive guest reboot.' }
Start-Sleep -Seconds 2
$session = New-RecoverySession
$Cookie=$session.Cookie; $CsrfToken=$session.CsrfToken
Read-RecoveryStatus 'package-recovery-reboot'
$null = Read-PrivateWorkloadRoot
if ((Invoke-Guest -Command 'cat /sys/fs/cgroup/cgroup.subtree_control') -ne $controllersBefore) { throw 'Workload provision changed global controllers.' }
$facts.workloadRootRecreatedAfterBoot = $true
$facts.globalControllersUnchanged = $true

if ((Invoke-Guest -Command 'find /etc/elysium/package-transactions -type f -exec sha256sum {} \; | sort') -ne $history) { throw 'Restart or reboot appended terminal history.' }
$facts.bootIdBefore=$oldBoot; $facts.bootIdAfter=$newBoot
$facts.restartAndBootHistoryUnchanged=$true

$null = Invoke-Guest -Command 'mkdir /sys/fs/cgroup/elysium-packages/unknown'
$unknown = Invoke-Http -Method GET -Path '/api/v1/ecosystem/recovery' -Cookie $Cookie
if ($unknown.Status -ne 503) { throw 'Packaged read ignored unknown workload.' }
$null = Invoke-Guest -Command '/etc/init.d/elysiumd restart; sleep 1; ! pidof elysiumd >/dev/null 2>&1 && test -d /sys/fs/cgroup/elysium-packages/unknown'
$null = Invoke-Guest -Command '/etc/init.d/elysiumd stop; rmdir /sys/fs/cgroup/elysium-packages/unknown; chmod 777 /sys/fs/cgroup/elysium-packages; /etc/init.d/elysiumd start; sleep 1; ! pidof elysiumd >/dev/null 2>&1'
$unsafeMetadata = (Invoke-Guest -Command 'ls -ldn /sys/fs/cgroup/elysium-packages') -split '\s+'
if ($unsafeMetadata[0] -ne 'drwxrwxrwx') { throw 'Unsafe workload root permissions were repaired silently.' }
$null = Invoke-Guest -Command '/etc/init.d/elysiumd stop; chmod 700 /sys/fs/cgroup/elysium-packages; /etc/init.d/elysiumd start'
Start-Sleep -Seconds 1
$session = New-RecoverySession
$Cookie=$session.Cookie; $CsrfToken=$session.CsrfToken
Read-RecoveryStatus 'package-recovery-root-verified'
$facts.unknownWorkloadPreserved = $true
$facts.unsafeWorkloadRootNotRepaired = $true
$null = Invoke-Guest -Command 'printf partial > /etc/elysium/package-transactions/unfinished'
$corrupt = Invoke-Http -Method GET -Path '/api/v1/ecosystem/recovery' -Cookie $Cookie
if ($corrupt.Status -ne 503) { throw 'Packaged recovery ignored corrupt history.' }
$null = Invoke-Guest -Command '/etc/init.d/elysiumd restart; sleep 1; ! pidof elysiumd >/dev/null 2>&1'
$null = Invoke-Guest -Command '/etc/init.d/elysiumd stop; rm /etc/elysium/package-transactions/unfinished; mv /etc/elysium/package-transactions /etc/elysium/package-transactions-held; /etc/init.d/elysiumd start; sleep 1; ! pidof elysiumd >/dev/null 2>&1; test ! -e /etc/elysium/package-transactions'
$diagnostic = Invoke-Guest -Command 'logread -e "elysiumd package recovery startup refused"'
[IO.File]::WriteAllText("$recoveryEvidence/procd-refused.log", $diagnostic, $utf8)
if (!$diagnostic.Contains('unknown entry') -or !$diagnostic.Contains('No such file')) { throw 'procd refusal diagnostics did not confirm corrupt and missing roots.' }
$null = Invoke-Guest -Command '/etc/init.d/elysiumd stop; mv /etc/elysium/package-transactions-held /etc/elysium/package-transactions; /etc/init.d/elysiumd start'
Start-Sleep -Seconds 1
$session = New-RecoverySession
$Cookie=$session.Cookie; $CsrfToken=$session.CsrfToken
Read-RecoveryStatus 'package-recovery-final'
$after = Invoke-Guest -Command 'sha256sum /lib/apk/db/installed /lib/apk/db/scripts.tar.gz /lib/apk/db/triggers /etc/apk/world /etc/config/network /etc/config/firewall'
[IO.File]::WriteAllText("$recoveryEvidence/state-before.txt", $before, $utf8)
[IO.File]::WriteAllText("$recoveryEvidence/state-after.txt", $after, $utf8)
if ($before -ne $after) { throw 'Recovery service gate altered package or network content after deployment.' }
$facts.corruptAndMissingRootsRefused=$true
$facts.postDeploymentStateUnchanged=$true
$facts.canExecute=$false
[pscustomobject]@{ Cookie=$Cookie; CsrfToken=$CsrfToken; Facts=$facts }
