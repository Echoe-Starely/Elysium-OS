# Runs only after a real APK installation in the isolated dependency harness.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$ProjectRoot,
  [Parameter(Mandatory)][string]$EvidenceDirectory,
  [Parameter(Mandatory)][string]$Prefix,
  [string]$InstalledFileReceiptPath,
  [switch]$CheckExecutionCapabilities,
  [switch]$CheckNativeApplications,
  [switch]$CheckNativeApplicationReview,
  [switch]$CheckNativeApplicationRuntime,
  [switch]$CheckPackageTaskList,
  [switch]$CheckHttpResources
)
$ErrorActionPreference = 'Stop'
if (!$InstalledFileReceiptPath) { $InstalledFileReceiptPath = Join-Path $ProjectRoot 'Documentation/Development/Performance/20261111-package-sdk/r1026.json' }
$receipt = Get-Content -LiteralPath $InstalledFileReceiptPath -Raw | ConvertFrom-Json
if ($receipt.package.sha256 -cne $productPackageHash) { throw 'The lifecycle receipt describes another package.' }
if ($receipt.package.version -notmatch '^0\.1\.0-r[1-9][0-9]{3}$') { throw 'Unexpected package receipt version.' }
foreach ($required in @('usr/sbin/elysiumd','usr/sbin/elysium-networkd','usr/sbin/elysium-set-admin-password','etc/config/elysiumd','etc/init.d/elysiumd','etc/init.d/elysium-networkd','etc/init.d/elysium-network-recovery','etc/init.d/elysium-package-rpcd')) {
  if ($required -notin @($receipt.files.PSObject.Properties.Name)) { throw "Package receipt is incomplete: $required" }
}
$facts = [ordered]@{package=$receipt.package.version;checks=[ordered]@{}}
foreach ($file in $receipt.files.PSObject.Properties) {
  $actual = Get-GuestHash -Path "/$($file.Name)"
  if ($actual -cne $file.Value.sha256) { throw "Installed package content differs: $($file.Name)" }
}
$facts.checks.installedFilesMatchSdk = $true
$null = Invoke-Guest -Command @'
set -eu
for directory in /etc/elysium/auth /etc/elysium/package-transactions /etc/elysium/service-release; do
    test "$(ls -ldn "$directory" | cut -d' ' -f1)" = drwx------
done
test "$(uci -q get elysiumd.main.package_managed_rpcd_enabled)" = 0
test "$(uci -q get elysiumd.main.package_rpcd_upgrade_enabled)" = 0
/etc/init.d/elysium-package-rpcd start
test ! -e /etc/elysium/service-release/activation.json
uci set elysiumd.main.enabled=1
uci set elysiumd.main.package_rpcd_upgrade_enabled=1
uci commit elysiumd
/etc/init.d/elysiumd start || true
sleep 1
! pidof elysiumd >/dev/null 2>&1
! netstat -lnt | grep -q 127.0.0.1:9080
uci set elysiumd.main.package_rpcd_upgrade_enabled=0
uci set elysiumd.main.authentication_enabled=1
uci set elysiumd.main.login_setup_enabled=1
uci commit elysiumd
/etc/init.d/elysiumd enable
/etc/init.d/elysiumd start
'@
$facts.checks.privateDirectories = $true
$facts.checks.writesDefaultOff = $true
$facts.checks.incompleteWriteConfigurationRefused = $true

function Wait-LifecycleHttp {
  $deadline = (Get-Date).AddSeconds(15)
  do {
    $null = & ssh @sshArguments 'netstat -lnt | grep -q 127.0.0.1:9080' 2>$null
    if (!$LASTEXITCODE) { return }
    if ((Get-Date) -ge $deadline) { throw 'Packaged HTTP service did not start.' }
    Start-Sleep -Milliseconds 100
  } while ($true)
}
function Login-Lifecycle {
  $response = Invoke-Http -Method POST -Path '/api/v1/auth/login' -ContentType 'application/json' -Origin 'http://127.0.0.1' -Body '{"username":"Elysium","password":"test86"}'
  $match = [regex]::Match($response.Raw, '(?im)^Set-Cookie:\s*(elysium_session=[A-Za-z0-9_-]{43});')
  if ($response.Status -ne 200 -or !$match.Success -or $response.Body.username -cne 'Elysium') { throw 'Packaged login failed.' }
  [pscustomobject]@{Cookie=$match.Groups[1].Value;CsrfToken=$response.Body.csrfToken}
}
function Assert-NativeRuntime {
  param($Response)
  if ($Response.Status -ne 200 -or $Response.Body.readOnly -ne $true -or $Response.Body.canExecute -ne $false -or
      $Response.Body.scope -cne 'procdRuntimeObservationOnly' -or $Response.Body.healthStatus -cne 'notEvaluated' -or
      $Response.Body.application.id -cne 'elysium.system' -or $Response.Body.application.packageVersion -cne $receipt.package.version -or
      $Response.Body.applicationRevision -cnotmatch '^app-[a-f0-9]{64}$' -or @($Response.Body.services).Count -ne 2) { throw 'Installed native runtime observation differs.' }
  $backend = @($Response.Body.services | Where-Object name -CEQ 'elysiumd')
  $network = @($Response.Body.services | Where-Object name -CEQ 'elysium-networkd')
  if ($backend.Count -ne 1 -or $backend[0].registered -ne $true -or $backend[0].instances -ne 1 -or $backend[0].runningInstances -ne 1 -or
      $network.Count -ne 1 -or $network[0].runningInstances -ne 0) { throw 'Native service counters do not match installed service policy.' }
}
function Assert-HttpWorkers {
  $threadCount = Invoke-Guest -Command @'
set -eu
pid=$(pidof elysiumd)
test -n "$pid"
test "$(sed -n 's/^Threads:[[:space:]]*//p' /proc/$pid/status)" = 9
for number in $(seq 0 7); do
    test "$(cat /proc/$pid/task/*/comm | grep -c "^http-$number$")" = 1
done
printf 9
'@
  if ($threadCount -cne '9') { throw 'Installed HTTP worker count differs.' }
  9
}
Wait-LifecycleHttp
$setup = Invoke-Http -Method GET -Path '/api/v1/auth/setup'
if ($setup.Status -ne 200 -or !$setup.Body.setupRequired) { throw 'Fresh installation did not require a password.' }
$short = Invoke-Http -Method POST -Path '/api/v1/auth/setup' -ContentType 'application/json' -Origin 'http://127.0.0.1' -Body '{"password":"test8","confirmation":"test8"}'
if ($short.Status -ne 400) { throw 'Five-character password was accepted.' }
$set = Invoke-Http -Method POST -Path '/api/v1/auth/setup' -ContentType 'application/json' -Origin 'http://127.0.0.1' -Body '{"password":"test86","confirmation":"test86"}'
if ($set.Status -ne 201 -or $set.Body.setupRequired) { throw 'Six-character password setup failed.' }
$again = Invoke-Http -Method POST -Path '/api/v1/auth/setup' -ContentType 'application/json' -Origin 'http://127.0.0.1' -Body '{"password":"changed","confirmation":"changed"}'
if ($again.Status -ne 409) { throw 'A second setup replaced the credential.' }
$session = Login-Lifecycle
$credential = Get-GuestHash -Path '/etc/elysium/auth/admin.json'
$null = Invoke-Guest -Command 'test "$(ls -ln /etc/elysium/auth/admin.json | cut -d'' '' -f1)" = -rw-------'
$denied = Invoke-Http -Method GET -Path '/api/v1/system/snapshot'
$snapshot = Invoke-Http -Method GET -Path '/api/v1/system/snapshot' -Cookie $session.Cookie
$submit = Invoke-Http -Method POST -Path '/api/v1/ecosystem/tasks' -ContentType 'application/json' -Origin 'http://127.0.0.1' -Cookie $session.Cookie -CsrfToken $session.CsrfToken -Body '{}'
if ($denied.Status -ne 401 -or $snapshot.Status -ne 200 -or $submit.Status -ne 403) { throw 'Installed authentication or package capability boundary differs.' }
if ($CheckExecutionCapabilities) {
  $anonymousCapabilities = Invoke-Http -Method GET -Path '/api/v1/ecosystem/capabilities'
  $capabilities = Invoke-Http -Method GET -Path '/api/v1/ecosystem/capabilities' -Cookie $session.Cookie
  if ($anonymousCapabilities.Status -ne 401 -or $capabilities.Status -ne 200 -or $capabilities.Body.submissionEnabled -ne $false -or
      @($capabilities.Body.supportedIntents).Count -ne 0 -or $capabilities.Body.source -cne 'openwrt' -or
      $capabilities.Body.requiresCapability -cne 'package.write' -or $capabilities.Body.requiresReviewedPlan -ne $true) { throw 'Installed capability discovery is inconsistent.' }
  $facts.checks.executionCapabilities = $capabilities.Body
}
if ($CheckNativeApplications) {
  $anonymousApplications = Invoke-Http -Method GET -Path '/api/v1/ecosystem/native-applications'
  $applications = Invoke-Http -Method GET -Path '/api/v1/ecosystem/native-applications' -Cookie $session.Cookie
  $application = @($applications.Body.applications)[0]
  if ($anonymousApplications.Status -ne 401 -or $applications.Status -ne 200 -or $applications.Body.readOnly -ne $true -or
      $applications.Body.grantsCapabilities -ne $false -or @($applications.Body.applications).Count -ne 1 -or
      $application.id -cne 'elysium.system' -or $application.package -cne 'elysiumd' -or $application.state -cne 'installed' -or
      $application.packageVersion -cne $receipt.package.version -or $application.trustStatus -cne 'notEvaluated' -or
      (@($application.services) -join ',') -cne 'elysium-networkd,elysiumd') { throw 'Installed native application declaration differs.' }
  $write = Invoke-Http -Method POST -Path '/api/v1/ecosystem/native-applications' -ContentType 'application/json' -Origin 'http://127.0.0.1' -Cookie $session.Cookie -CsrfToken $session.CsrfToken -Body '{}'
  if ($write.Status -ne 405) { throw 'Native declaration observation accepted a write.' }
  $facts.checks.nativeApplications = $applications.Body
  $facts.checks.nativeApplicationsAnonymous = $anonymousApplications.Status
  $facts.checks.nativeApplicationsWrite = $write.Status
}
if ($CheckNativeApplicationRuntime) {
  $runtimePath = '/api/v1/ecosystem/native-applications/elysium.system/runtime'
  $anonymousRuntime = Invoke-Http -Method GET -Path $runtimePath
  $nativeRuntime = Invoke-Http -Method GET -Path $runtimePath -Cookie $session.Cookie
  Assert-NativeRuntime $nativeRuntime
  $runtimeWrite = Invoke-Http -Method POST -Path $runtimePath -ContentType 'application/json' -Origin 'http://127.0.0.1' -Cookie $session.Cookie -CsrfToken $session.CsrfToken -Body '{}'
  if ($anonymousRuntime.Status -ne 401 -or $runtimeWrite.Status -ne 405) { throw 'Native runtime read authority differs.' }
  $facts.checks.nativeApplicationRuntime = $nativeRuntime.Body
  $facts.checks.nativeApplicationRuntimeAnonymous = $anonymousRuntime.Status
  $facts.checks.nativeApplicationRuntimeWrite = $runtimeWrite.Status
}
$facts.checks.passwordSetup = @{fiveCharacters=$short.Status;sixCharacters=$set.Status;repeat=$again.Status;username='Elysium';anonymous=$denied.Status;authorized=$snapshot.Status;packageWrite=$submit.Status}
if ($CheckHttpResources) { $facts.checks.httpResourceThreadsBeforeBoot = Assert-HttpWorkers }
if ($CheckPackageTaskList) {
  $anonymousList = Invoke-Http -Method GET -Path '/api/v1/ecosystem/tasks'
  $unconfiguredList = Invoke-Http -Method GET -Path '/api/v1/ecosystem/tasks' -Cookie $session.Cookie
  if ($anonymousList.Status -ne 401 -or $unconfiguredList.Status -ne 503 -or $unconfiguredList.Body.error -cne 'package_tasks_unavailable') { throw 'Unconfigured task discovery was reported as a clean history.' }
  $facts.checks.packageTaskListAnonymous = $anonymousList.Status
  $facts.checks.packageTaskListUnconfigured = $unconfiguredList.Status
}

$null = Invoke-Guest -Command @'
set -eu
/etc/init.d/elysiumd stop
for attempt in $(seq 1 5); do
    pidof elysiumd >/dev/null 2>&1 || break
    sleep 1
done
! pidof elysiumd >/dev/null 2>&1
! netstat -lnt | grep -q 127.0.0.1:9080
uci set elysiumd.main.package_recovery_enabled=1
uci set elysiumd.main.package_workload_recovery_enabled=1
uci commit elysiumd
/etc/init.d/elysiumd start
'@
Wait-LifecycleHttp
$expired = Invoke-Http -Method GET -Path '/api/v1/system/snapshot' -Cookie $session.Cookie
if ($expired.Status -ne 401) { throw 'A session survived service restart.' }
$session = Login-Lifecycle
$recovery = Invoke-Http -Method GET -Path '/api/v1/ecosystem/recovery' -Cookie $session.Cookie
if ($recovery.Status -ne 200 -or $recovery.Body.transactions -ne 0 -or $recovery.Body.status -cne 'noOutstandingTransactions') { throw 'Installed startup recovery is unavailable.' }
$facts.checks.serviceStopStart = $true
$facts.checks.startupRecovery = $true
if ($CheckPackageTaskList) {
  $taskList = Invoke-Http -Method GET -Path '/api/v1/ecosystem/tasks' -Cookie $session.Cookie
  if ($taskList.Status -ne 200 -or $null -ne $taskList.Body.queue.tasks -or $null -eq $taskList.Body.journal.tasks -or @($taskList.Body.journal.tasks).Count -ne 0) { throw 'Installed task discovery did not distinguish an unconfigured queue from verified empty history.' }
  $facts.checks.packageTaskListAfterRecovery = $taskList.Body
}
$bootBefore = Invoke-Guest -Command 'cat /proc/sys/kernel/random/boot_id'
$null = Invoke-Guest -Command 'sync'
& ssh @sshArguments 'reboot -f' 2>$null | Out-Null
$deadline = (Get-Date).AddSeconds(120)
do {
  if ($process.HasExited -or (Get-Date) -ge $deadline) { throw 'Installed package did not survive guest reboot.' }
  $bootAfter = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
  if (!$LASTEXITCODE -and $bootAfter -match '^[a-f0-9-]{36}$' -and $bootAfter -cne $bootBefore) { break }
  Start-Sleep -Milliseconds 500
} while ($true)
Wait-LifecycleHttp
$expired = Invoke-Http -Method GET -Path '/api/v1/system/snapshot' -Cookie $session.Cookie
if ($expired.Status -ne 401) { throw 'A session survived kernel reboot.' }
$session = Login-Lifecycle
$snapshot = Invoke-Http -Method GET -Path '/api/v1/system/snapshot' -Cookie $session.Cookie
if ($snapshot.Status -ne 200 -or (Get-GuestHash -Path '/etc/elysium/auth/admin.json') -cne $credential) { throw 'Reboot changed credentials or lost the installed service.' }
if ($CheckHttpResources) { $facts.checks.httpResourceThreadsAfterBoot = Assert-HttpWorkers }
if ($CheckPackageTaskList) {
  $taskListAfterBoot = Invoke-Http -Method GET -Path '/api/v1/ecosystem/tasks' -Cookie $session.Cookie
  if ($taskListAfterBoot.Status -ne 200 -or ($taskListAfterBoot.Body | ConvertTo-Json -Depth 5 -Compress) -cne ($taskList.Body | ConvertTo-Json -Depth 5 -Compress)) { throw 'Installed task discovery changed after reboot.' }
  $facts.checks.packageTaskListAfterBoot = $taskListAfterBoot.Body
}
if ($CheckExecutionCapabilities) {
  $capabilitiesAfterBoot = Invoke-Http -Method GET -Path '/api/v1/ecosystem/capabilities' -Cookie $session.Cookie
  if ($capabilitiesAfterBoot.Status -ne 200 -or ($capabilitiesAfterBoot.Body | ConvertTo-Json -Compress -Depth 4) -cne ($capabilities.Body | ConvertTo-Json -Compress -Depth 4)) { throw 'Installed capabilities changed after reboot.' }
  $facts.checks.executionCapabilitiesAfterBoot = $capabilitiesAfterBoot.Body
}
if ($CheckNativeApplications) {
  $applicationsAfterBoot = Invoke-Http -Method GET -Path '/api/v1/ecosystem/native-applications' -Cookie $session.Cookie
  if ($applicationsAfterBoot.Status -ne 200 -or ($applicationsAfterBoot.Body.applications | ConvertTo-Json -Compress -Depth 5) -cne ($applications.Body.applications | ConvertTo-Json -Compress -Depth 5)) { throw 'Native application declarations changed after reboot.' }
  $declarationPath='usr/share/elysium/applications/elysium.system.json'
  if ((Get-GuestHash -Path "/$declarationPath") -cne $receipt.files.$declarationPath.sha256) { throw 'Native declaration file changed.' }
  $facts.checks.nativeApplicationsAfterBoot = $applicationsAfterBoot.Body
}
if ($CheckNativeApplicationRuntime) {
  $nativeRuntimeAfterBoot = Invoke-Http -Method GET -Path $runtimePath -Cookie $session.Cookie
  Assert-NativeRuntime $nativeRuntimeAfterBoot
  if ($nativeRuntimeAfterBoot.Body.applicationRevision -cne $nativeRuntime.Body.applicationRevision) { throw 'Native application identity changed after reboot.' }
  $facts.checks.nativeApplicationRuntimeAfterBoot = $nativeRuntimeAfterBoot.Body
}
$null = Invoke-Guest -Command "apk info -e 'elysiumd=$($receipt.package.version)'"
$null = Invoke-Guest -Command @'
set -eu
test "$(uci -q get elysiumd.main.package_rpcd_upgrade_enabled)" = 0
test "$(uci -q get elysiumd.main.package_managed_rpcd_enabled)" = 0
test ! -e /etc/elysium/service-release/activation.json
test "$(ls -ldn /sys/fs/cgroup/elysium-packages | cut -d' ' -f1)" = drwx------
'@
$facts.checks.reboot = @{before=$bootBefore;after=$bootAfter;credentialUnchanged=$true;login=$true;oldSessionRejected=$true}
$facts.checks.installedVersionPreserved = $true
$facts.checks.nativeWriteFlagsStillOff = $true
if ($CheckNativeApplicationReview) {
  # Only the disposable guest's policy is extended, then restored byte-for-byte.
  # Product defaults and all execution switches stay unchanged.
  $reviewPath = '/api/v1/ecosystem/native-applications/elysium.system/upgrade-review'
  $reviewArgs = @{Method='POST';Path=$reviewPath;ContentType='application/json';Origin='http://127.0.0.1';Body='{"expected":null}'}
  $anonymousReview = Invoke-Http @reviewArgs
  $readOnlyReview = Invoke-Http @reviewArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($anonymousReview.Status -ne 401 -or $readOnlyReview.Status -ne 403) { throw 'Native upgrade review did not require the original write policy.' }
  $protected = @{}
  foreach ($path in @('/lib/apk/db/installed','/etc/config/network','/etc/config/dhcp','/etc/config/firewall')) { $protected[$path] = Get-GuestHash -Path $path }
  $null = Invoke-Guest -Command @'
set -eu
umask 077
/etc/init.d/elysiumd stop
for attempt in $(seq 1 5); do
    pidof elysiumd >/dev/null 2>&1 || break
    sleep 1
done
! pidof elysiumd >/dev/null 2>&1
! netstat -lnt | grep -q 127.0.0.1:9080
cp -p /etc/elysium/auth/admin.json /tmp/elysium-review-admin-original.json
! grep -q '"package.write"' /etc/elysium/auth/admin.json
sed 's/"network.write"/"network.write", "package.write"/' /tmp/elysium-review-admin-original.json > /etc/elysium/auth/admin.json
grep -q '"package.write"' /etc/elysium/auth/admin.json
/etc/init.d/elysiumd start
'@
  Wait-LifecycleHttp
  $session = Login-Lifecycle
  $review = Invoke-Http @reviewArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($review.Status -ne 200 -or $review.Body.readOnly -ne $true -or $review.Body.canExecute -ne $false -or
      $review.Body.application.id -cne 'elysium.system' -or $review.Body.application.packageVersion -cne $receipt.package.version -or
      $review.Body.review.preflight.intent.package -cne 'elysiumd' -or $review.Body.review.preflight.intent.action -cne 'upgrade' -or
      $review.Body.applicationRevision -cnotmatch '^app-[a-f0-9]{64}$' -or $null -ne $review.Body.review.planId) { throw 'Installed native upgrade review differs.' }
  $missingCsrf = Invoke-Http @reviewArgs -Cookie $session.Cookie
  $badOriginArgs = $reviewArgs.Clone(); $badOriginArgs.Origin = 'http://attacker.invalid'
  $badOrigin = Invoke-Http @badOriginArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  $wrongTypeArgs = $reviewArgs.Clone(); $wrongTypeArgs.ContentType = 'text/plain'
  $wrongType = Invoke-Http @wrongTypeArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  $extraArgs = $reviewArgs.Clone(); $extraArgs.Body = '{"expected":null,"package":"rpcd"}'
  $extra = Invoke-Http @extraArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  $get = Invoke-Http -Method GET -Path $reviewPath -Cookie $session.Cookie
  $missingArgs = $reviewArgs.Clone(); $missingArgs.Path = '/api/v1/ecosystem/native-applications/elysium.unknown/upgrade-review'
  $missing = Invoke-Http @missingArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($missingCsrf.Status -ne 403 -or $badOrigin.Status -ne 403 -or $wrongType.Status -ne 415 -or $extra.Status -ne 400 -or $get.Status -ne 405 -or $missing.Status -ne 404) { throw 'Installed native upgrade review request boundaries differ.' }
  $compareArgs = $reviewArgs.Clone()
  $compareArgs.Body = @{expected=@{applicationRevision=$review.Body.applicationRevision;planId=('tx-' + ('0' * 64))}} | ConvertTo-Json -Compress
  $planChanged = Invoke-Http @compareArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($planChanged.Status -ne 409 -or $planChanged.Body.error -cne 'package_plan_changed') { throw 'An unavailable plan matched a caller observation.' }
  $null = Invoke-Guest -Command @'
set -eu
cp -p /usr/share/elysium/applications/elysium.system.json /tmp/elysium-review-application-original.json
sed 's/"version": "0.1.0"/"version": "0.1.1"/' /tmp/elysium-review-application-original.json > /usr/share/elysium/applications/elysium.system.json
grep -q '"version": "0.1.1"' /usr/share/elysium/applications/elysium.system.json
'@
  $applicationChanged = Invoke-Http @compareArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($applicationChanged.Status -ne 409 -or $applicationChanged.Body.error -cne 'native_application_changed') { throw 'Changed application declaration reused an old observation.' }
  $null = Invoke-Guest -Command @'
set -eu
cp -p /tmp/elysium-review-application-original.json /usr/share/elysium/applications/elysium.system.json
'@
  $restoredReview = Invoke-Http @reviewArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($restoredReview.Status -ne 200 -or ($restoredReview.Body | ConvertTo-Json -Depth 10 -Compress) -cne ($review.Body | ConvertTo-Json -Depth 10 -Compress)) { throw 'Restored declaration did not recover the original review.' }
  $null = Invoke-Guest -Command @'
set -eu
/etc/init.d/elysiumd stop
for attempt in $(seq 1 5); do
    pidof elysiumd >/dev/null 2>&1 || break
    sleep 1
done
! pidof elysiumd >/dev/null 2>&1
! netstat -lnt | grep -q 127.0.0.1:9080
cp -p /tmp/elysium-review-admin-original.json /etc/elysium/auth/admin.json
/etc/init.d/elysiumd start
'@
  Wait-LifecycleHttp
  $session = Login-Lifecycle
  $restoredDenied = Invoke-Http @reviewArgs -Cookie $session.Cookie -CsrfToken $session.CsrfToken
  if ($restoredDenied.Status -ne 403 -or (Get-GuestHash -Path '/etc/elysium/auth/admin.json') -cne $credential -or
      (Get-GuestHash -Path '/usr/share/elysium/applications/elysium.system.json') -cne $receipt.files.'usr/share/elysium/applications/elysium.system.json'.sha256) { throw 'Temporary review fixture did not restore the installed identity and policy.' }
  foreach ($path in $protected.Keys) { if ((Get-GuestHash -Path $path) -cne $protected[$path]) { throw "Read-only application review changed $path" } }
  $null = Invoke-Guest -Command 'test ! -e /etc/elysium/service-release/activation.json && test "$(uci -q get elysiumd.main.package_rpcd_upgrade_enabled)" = 0 && test "$(uci -q get elysiumd.main.package_managed_rpcd_enabled)" = 0'
  $facts.checks.nativeApplicationReview = @{
    review=$review.Body;restoredReview=$restoredReview.Body;anonymous=$anonymousReview.Status;defaultPolicy=$readOnlyReview.Status
    missingCsrf=$missingCsrf.Status;badOrigin=$badOrigin.Status;wrongType=$wrongType.Status;extraField=$extra.Status;wrongMethod=$get.Status;missingApplication=$missing.Status
    planChanged=$planChanged.Body;applicationChanged=$applicationChanged.Body;changedDeclarationStatus=$applicationChanged.Status;changedPlanStatus=$planChanged.Status
    restoredPolicy=$restoredDenied.Status;credentialRestored=$true;declarationRestored=$true;packageDatabaseAndNetworkUnchanged=$true;onNewKernel=$true
  }
}
if ($CheckHttpResources) { $facts.checks.httpResourceThreadsFinal = Assert-HttpWorkers }
$facts.status = 'PASS'
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory "$Prefix-lifecycle.json"), ($facts | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
$facts
