[CmdletBinding()]
param(
  [string]$RuntimePath,
  [string]$ImagePath,
  [switch]$ValidatePreflight,
  [switch]$ValidateJournal,
  [switch]$ValidateArtifacts,
  [switch]$ValidateReviewedExecution,
  [switch]$ValidateDispatchedExecution,
  [switch]$ValidateWorkloadLimits,
  [ValidateSet('none','receiver','parent','ack','ack-early','ack-discard')][string]$DispatchedFault = 'none',
  [switch]$ValidateConfiguredLaunch,
  [switch]$ValidateConfiguredUpgrade,
  [switch]$ValidateConfiguredUpgradeRefusal,
  [switch]$ValidateConfiguredRuntimeRefusal,
  [switch]$ValidateConfiguredRuntimeInodeRefusal,
  [ValidateSet('none','worker','supervisor','coordinator')][string]$ConfiguredFault = 'none',
  [ValidateSet('none','postCommit','storageFull','storageInodes','memoryOom','nativeTimeout','outputLimit','traceOutput','sigsys')][string]$ConfiguredHookFault = 'none',
  [string]$BackupTestBinaryPath,
  [ValidateRange(30, 300)][int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
if ($ValidateJournal -and !$ValidatePreflight) { throw 'Journal validation requires -ValidatePreflight.' }
if ($ValidateArtifacts -and !$ValidatePreflight) { throw 'Artifact validation requires -ValidatePreflight.' }
if ($BackupTestBinaryPath -and !$ValidateArtifacts) { throw 'BackupTestBinaryPath requires -ValidateArtifacts.' }
if ($ValidateReviewedExecution -and (!$BackupTestBinaryPath -or $ValidateConfiguredLaunch)) { throw 'Reviewed execution requires the ordinary complete backup suite without configured launch faults.' }
if ($ValidateDispatchedExecution -and !$ValidateReviewedExecution) { throw 'Dispatched execution requires the original complete reviewed execution regression.' }
if ($DispatchedFault -ne 'none' -and !$ValidateDispatchedExecution) { throw 'Dispatched fault requires explicit dispatched execution validation.' }
if ($ValidateWorkloadLimits -and (!$BackupTestBinaryPath -or !$ValidateDispatchedExecution -or !$ValidateJournal -or $ValidateConfiguredLaunch -or $DispatchedFault -ne 'none')) { throw 'Resource limit validation requires the complete normal reviewed/dispatched execution and journal regression.' }
if ($ValidateConfiguredLaunch -and !$BackupTestBinaryPath) { throw 'Configured launch requires the complete backup/preparation suite.' }
if ($ValidateConfiguredRuntimeRefusal -and !$ValidateConfiguredLaunch) { throw 'Runtime refusal requires configured launch validation.' }
if ($ValidateConfiguredRuntimeInodeRefusal -and (!$ValidateConfiguredLaunch -or $ValidateConfiguredRuntimeRefusal -or $ValidateConfiguredUpgrade -or $ConfiguredFault -ne 'none' -or $ConfiguredHookFault -ne 'none')) { throw 'Runtime inode refusal requires its own fixed launch without other fault modes.' }
if ($ConfiguredFault -ne 'none' -and (!$ValidateConfiguredLaunch -or $ValidateConfiguredRuntimeRefusal)) { throw 'Configured fault requires a fixed launch without runtime refusal.' }
if ($ConfiguredHookFault -ne 'none' -and (!$ValidateConfiguredLaunch -or $ValidateConfiguredRuntimeRefusal -or $ConfiguredFault -ne 'none')) { throw 'Configured hook fault requires a fixed launch without another fault mode.' }
if ($ValidateConfiguredUpgradeRefusal -and !$ValidateConfiguredUpgrade) { throw 'Upgrade refusal requires configured upgrade.' }
if ($ValidateConfiguredUpgrade -and (!$ValidateConfiguredLaunch -or $ValidateConfiguredRuntimeRefusal -or $ConfiguredHookFault -ne 'none' -or ($ValidateConfiguredUpgradeRefusal -and $ConfiguredFault -ne 'none'))) { throw 'Configured upgrade requires fixed launch without runtime/hook/refusal fault combinations.' }
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
. (Join-Path $PSScriptRoot 'fixtures/PackageTreeEffects.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baselinePath = Join-Path $PSScriptRoot 'm0-n5105.json'
$baseline = Get-Content -LiteralPath $baselinePath -Raw | ConvertFrom-Json
$profilePath = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot $baseline.profile))
$profile = Get-Content -LiteralPath $profilePath -Raw | ConvertFrom-Json
$artifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)
if (!$ImagePath) { $ImagePath = Join-Path $projectRoot ".tmp/qemu/images/$($artifact.filename -replace '\.gz$', '')" }
$resolvedImagePath = (Resolve-Path -LiteralPath $ImagePath).Path
$binaryPath = Join-Path $projectRoot '.tmp/openwrt-artifacts/x86_64/elysiumd'
$binaryHash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
$checksum = (Get-Content -LiteralPath "$binaryPath.sha256" -Raw).Trim().Split(' ')[0]
if ($checksum -ne $binaryHash) { throw 'Candidate checksum mismatch. Run Build-Elysiumd.ps1 first.' }
& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -RequireRuntime -RuntimePath $RuntimePath | Out-Null
& (Join-Path $PSScriptRoot 'Test-QemuProductTopology.ps1') | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try { $listener.Start(); $managementPort = ([Net.IPEndPoint]$listener.LocalEndpoint).Port } finally { $listener.Stop() }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount 2 -EnableLocalManagement -ManagementHostPort $managementPort
$timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$evidence = Join-Path $projectRoot ".tmp/qemu/evidence/package-inventory-$timestamp"
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false)
$sshOptions = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$evidence/known-hosts",'-o','LogLevel=ERROR','-o','ConnectTimeout=2')
$sshArguments = @($sshOptions) + @('-p',[string]$managementPort,'root@127.0.0.1')
$scpArguments = @('-O') + @($sshOptions) + @('-P',[string]$managementPort)
$facts = [ordered]@{}
$trace = [Collections.Generic.List[object]]::new()
$process = $null
$runError = $null
$baseBefore = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()

function Invoke-Guest([string]$Command) {
  $output = ((& ssh @sshArguments $Command 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) { throw "Guest probe failed: $output" }
  return $output
}
function Send-GuestFile([string]$Local, [string]$Remote) {
  & scp @scpArguments $Local "root@127.0.0.1:$Remote" 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Guest upload failed.' }
}
function Receive-GuestFile([string]$Remote, [string]$Local) {
  & scp @scpArguments "root@127.0.0.1:$Remote" $Local 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Guest download failed.' }
}
function Invoke-Http([string]$Label, [string]$Path = '/api/v1/ecosystem/packages', [string]$Method = 'GET', [string]$Body = '', [string]$Cookie = '', [string]$Csrf = '', [int]$Port = 19080, [string]$Origin = 'http://127.0.0.1') {
  $headers = "Host: 127.0.0.1`r`nConnection: close`r`nContent-Type: application/json`r`nContent-Length: $([Text.Encoding]::UTF8.GetByteCount($Body))`r`n"
  if ($Cookie) { $headers += "Cookie: $Cookie`r`n" }
  if ($Csrf) { $headers += "X-Elysium-CSRF: $Csrf`r`nOrigin: $Origin`r`n" }
  $requestPath = Join-Path $evidence 'request.tmp'
  [IO.File]::WriteAllText($requestPath,"$Method $Path HTTP/1.1`r`n$headers`r`n$Body",$utf8)
  Send-GuestFile $requestPath '/tmp/package-review/request'
  $response = Invoke-Guest "nc 127.0.0.1 $Port < /tmp/package-review/request"
  $parts = [regex]::Split($response,"\r?\n\r?\n",2)
  $status = [regex]::Match($response,'^HTTP/1\.1 (\d{3})')
  if (!$status.Success -or $parts.Count -ne 2) { throw "Invalid HTTP response: $Label" }
  $cookieMatch = [regex]::Match($parts[0],'(?im)^Set-Cookie:\s*([^;\r\n]+)')
  $trace.Add([ordered]@{ label=$Label; method=$Method; status=[int]$status.Groups[1].Value })
  return [pscustomobject]@{ Status=[int]$status.Groups[1].Value; Body=($parts[1] | ConvertFrom-Json); Json=$parts[1]; Cookie=$cookieMatch.Groups[1].Value }
}
function Assert-Status($Response, [int]$Expected, [string]$Label) {
  if ($Response.Status -ne $Expected) { throw "$Label expected $Expected, got $($Response.Status): $($Response.Json)" }
}
. (Join-Path $PSScriptRoot 'fixtures/PackageOperationHistory.ps1')
. (Join-Path $PSScriptRoot 'fixtures/PackageAuthorization.ps1')
. (Join-Path $PSScriptRoot 'fixtures/PackageDispatchPreparation.ps1')
. (Join-Path $PSScriptRoot 'fixtures/PackageDispatchExecution.ps1')
  . (Join-Path $PSScriptRoot 'fixtures/PackagePlanReview.ps1')

try {
  $workspaceDisks = @()
  if ($BackupTestBinaryPath) {
    # Private disposable test file only; never a physical host disk.
    $workspaceDisk = [IO.Path]::GetFullPath((Join-Path $evidence 'workspace-tests.raw'))
    if (!$workspaceDisk.StartsWith([IO.Path]::GetFullPath($evidence) + [IO.Path]::DirectorySeparatorChar)) { throw 'Workspace test disk escaped evidence directory.' }
    $disk = [IO.File]::Open($workspaceDisk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $disk.SetLength(128MB) } finally { $disk.Dispose() }
    $linuxDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($workspaceDisk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or !$linuxDisk.StartsWith('/mnt/')) { throw 'Cannot resolve workspace test disk.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-workspace $linuxDisk
    if ($LASTEXITCODE -ne 0) { throw 'Could not format disposable workspace test file.' }
    $facts.workspaceTestDiskBytes = 128MB
    $workspaceDisks = @('-drive', "file=$workspaceDisk,format=raw,if=none,id=workspace-tests", '-device', 'virtio-blk-pci,drive=workspace-tests,serial=ely-workspace')
    # Separate disposable disk: retain a failed pair and a successful pair
    # together without changing the original 128MiB workspace test geometry.
    $pairDisk = [IO.Path]::GetFullPath((Join-Path $evidence 'workspace-pair-tests.raw'))
    if (!$pairDisk.StartsWith([IO.Path]::GetFullPath($evidence) + [IO.Path]::DirectorySeparatorChar)) { throw 'Paired test disk escaped evidence directory.' }
    $disk = [IO.File]::Open($pairDisk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $disk.SetLength(256MB) } finally { $disk.Dispose() }
    $linuxPairDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($pairDisk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or !$linuxPairDisk.StartsWith('/mnt/')) { throw 'Cannot resolve paired test disk.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-pair $linuxPairDisk
    if ($LASTEXITCODE -ne 0) { throw 'Could not format disposable paired test file.' }
    $facts.pairedWorkspaceTestDiskBytes = 256MB
    $workspaceDisks += @('-drive', "file=$pairDisk,format=raw,if=none,id=workspace-pair-tests", '-device', 'virtio-blk-pci,drive=workspace-pair-tests,serial=ely-pair')
    # Independent preparation evidence: preserve full 192+128MiB success and
    # 32+32MiB refusal without enlarging either established test volume.
    $preparationDisk = [IO.Path]::GetFullPath((Join-Path $evidence 'workspace-preparation-tests.raw'))
    if (!$preparationDisk.StartsWith([IO.Path]::GetFullPath($evidence) + [IO.Path]::DirectorySeparatorChar)) { throw 'Preparation test disk escaped evidence directory.' }
    $disk = [IO.File]::Open($preparationDisk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $disk.SetLength(512MB) } finally { $disk.Dispose() }
    $linuxPreparationDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($preparationDisk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or !$linuxPreparationDisk.StartsWith('/mnt/')) { throw 'Cannot resolve preparation test disk.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-preparation $linuxPreparationDisk
    if ($LASTEXITCODE -ne 0) { throw 'Could not format disposable preparation test file.' }
    $facts.mountedPreparationTestDiskBytes = 512MB
    $workspaceDisks += @('-drive', "file=$preparationDisk,format=raw,if=none,id=preparation-tests", '-device', 'virtio-blk-pci,drive=preparation-tests,serial=ely-preparation')
    $serviceDisk = [IO.Path]::GetFullPath((Join-Path $evidence 'workspace-service-tests.raw'))
    if (!$serviceDisk.StartsWith([IO.Path]::GetFullPath($evidence) + [IO.Path]::DirectorySeparatorChar)) { throw 'Service test disk escaped evidence directory.' }
    $disk = [IO.File]::Open($serviceDisk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $disk.SetLength(512MB) } finally { $disk.Dispose() }
    $linuxServiceDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($serviceDisk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or !$linuxServiceDisk.StartsWith('/mnt/')) { throw 'Cannot resolve service test disk.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-service $linuxServiceDisk
    if ($LASTEXITCODE -ne 0) { throw 'Could not format disposable service test file.' }
    $facts.serviceTestDiskBytes = 512MB
    $workspaceDisks += @('-drive', "file=$serviceDisk,format=raw,if=none,id=service-tests", '-device', 'virtio-blk-pci,drive=service-tests,serial=ely-service')
    if ($ValidateReviewedExecution) {
      $reviewedDisk=[IO.Path]::GetFullPath((Join-Path $evidence 'workspace-reviewed-execution.raw'))
      if(!$reviewedDisk.StartsWith([IO.Path]::GetFullPath($evidence)+[IO.Path]::DirectorySeparatorChar)){throw 'Reviewed test disk escaped evidence directory'}
      $disk=[IO.File]::Open($reviewedDisk,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
      try{$disk.SetLength(512MB)}finally{$disk.Dispose()}
      $linuxReviewed=((& wsl -d Ubuntu-24.04 -- wslpath -u ($reviewedDisk.Replace('\','/'))) -join '').Trim()
      if($LASTEXITCODE -ne 0 -or !$linuxReviewed.StartsWith('/mnt/')){throw 'Cannot resolve reviewed test disk'}
      & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-reviewed $linuxReviewed
      if($LASTEXITCODE -ne 0){throw 'Could not format disposable reviewed test file'}
      $facts.reviewedExecutionDiskBytes=512MB
      $workspaceDisks+=@('-drive',"file=$reviewedDisk,format=raw,if=none,id=reviewed-tests",'-device','virtio-blk-pci,drive=reviewed-tests,serial=ely-reviewed')
      if ($ValidateDispatchedExecution) {
        $dispatchDisk=[IO.Path]::GetFullPath((Join-Path $evidence 'workspace-dispatched-execution.raw'))
        if(!$dispatchDisk.StartsWith([IO.Path]::GetFullPath($evidence)+[IO.Path]::DirectorySeparatorChar)){throw 'Dispatch disk escaped evidence directory'}
        $disk=[IO.File]::Open($dispatchDisk,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
        try{$disk.SetLength(512MB)}finally{$disk.Dispose()}
        $linuxDispatch=((& wsl -d Ubuntu-24.04 -- wslpath -u ($dispatchDisk.Replace('\','/'))) -join '').Trim()
        if($LASTEXITCODE -ne 0 -or !$linuxDispatch.StartsWith('/mnt/')){throw 'Cannot resolve dispatch test disk'}
        & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-dispatch $linuxDispatch
        if($LASTEXITCODE -ne 0){throw 'Could not format disposable dispatch test file'}
        $facts.dispatchedExecutionDiskBytes=512MB
        $workspaceDisks+=@('-drive',"file=$dispatchDisk,format=raw,if=none,id=dispatch-tests",'-device','virtio-blk-pci,drive=dispatch-tests,serial=ely-dispatch')
      }
    }
  }
  if ($ValidateWorkloadLimits) {
    $limitsDisk=[IO.Path]::GetFullPath((Join-Path $evidence 'workspace-resource-limits.raw'))
    if(!$limitsDisk.StartsWith([IO.Path]::GetFullPath($evidence)+[IO.Path]::DirectorySeparatorChar)){throw 'Resource limit disk escaped evidence directory'}
    $disk=[IO.File]::Open($limitsDisk,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write)
    try{$disk.SetLength(768MB)}finally{$disk.Dispose()}
    $linuxLimits=((& wsl -d Ubuntu-24.04 -- wslpath -u ($limitsDisk.Replace('\','/'))) -join '').Trim()
    if($LASTEXITCODE -ne 0 -or !$linuxLimits.StartsWith('/mnt/')){throw 'Cannot resolve resource limit evidence disk'}
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-limits $linuxLimits
    if($LASTEXITCODE -ne 0){throw 'Could not format disposable resource limit evidence'}
    $facts.resourceLimitsDiskBytes=768MB
    $workspaceDisks+=@('-drive',"file=$limitsDisk,format=raw,if=none,id=resource-limits",'-device','virtio-blk-pci,drive=resource-limits,serial=ely-limits')
  }
  $arguments = @('-name','Elysium-Package-Inventory','-machine',$baseline.machine,'-m',[string]$baseline.memoryMiB,'-smp',[string]$baseline.cpus,
    '-drive',"if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
    '-drive',"file=$resolvedImagePath,format=raw,if=virtio,snapshot=on",'-display','none','-monitor','none','-serial',"file:$evidence/serial.log") + $workspaceDisks + @($topology.QemuArguments)
  if (!$ValidateJournal) { $arguments += '-no-reboot' }
  $quoted = $arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"','\"') + '"' } else { $_ } }
  $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($quoted -join ' ') -RedirectStandardError "$evidence/qemu-error.log" -WindowStyle Hidden -PassThru
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  $ready = $false
  while ((Get-Date) -lt $deadline) {
    if ($process.HasExited) { throw 'QEMU exited during startup.' }
    & ssh @sshArguments 'true' 2>$null
    if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    Start-Sleep -Milliseconds 500
  }
  if (!$ready) { throw 'Isolated guest did not become ready.' }
  $facts.release = Invoke-Guest '. /etc/openwrt_release; printf %s "$DISTRIB_RELEASE"'
  if ($facts.release -ne $profile.buildBaseline.release) { throw 'Wrong OpenWrt release.' }
  $facts.kernel = Invoke-Guest 'uname -r'
  if ($facts.kernel -ne $profile.buildBaseline.kernel) { throw 'Wrong kernel.' }
  $facts.apkVersion = Invoke-Guest 'apk --version'
  $facts.databaseHashBefore = Invoke-Guest 'sha256sum /lib/apk/db/installed | cut -d" " -f1'
  $facts.networkHashBefore = Invoke-Guest 'sha256sum /etc/config/network | cut -d" " -f1'
  $facts.worldHashBefore = Invoke-Guest 'sha256sum /etc/apk/world | cut -d" " -f1'
  $facts.scriptsHashBefore = Invoke-Guest 'sha256sum /lib/apk/db/scripts.tar.gz | cut -d" " -f1'
  $facts.triggersHashBefore = Invoke-Guest 'sha256sum /lib/apk/db/triggers | cut -d" " -f1'
  $facts.databaseFiles = Invoke-Guest 'ls -l /lib/apk/db /usr/lib/apk/db 2>/dev/null || true'
  $null = Invoke-Guest 'mkdir -m 700 /tmp/package-review'
  Send-GuestFile $binaryPath '/tmp/package-review/elysiumd'
  $facts.guestBinaryHash = Invoke-Guest 'sha256sum /tmp/package-review/elysiumd | cut -d" " -f1'
  if ($facts.guestBinaryHash -ne $binaryHash) { throw 'Uploaded binary checksum mismatch.' }
  $null = Invoke-Guest 'chmod 700 /tmp/package-review/elysiumd; printf "isolated-test-password-01\nisolated-test-password-01\n" | ELYSIUMD_AUTH_CREDENTIAL=/tmp/package-review/admin.json /tmp/package-review/elysiumd --create-admin-credential'
  $null = Invoke-Guest 'ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/tmp/package-review/admin.json ELYSIUMD_BIND=127.0.0.1:19080 /tmp/package-review/elysiumd > /tmp/package-review/server.log 2>&1 < /dev/null &'
  Start-Sleep -Seconds 1
  Assert-Status (Invoke-Http -Label 'unauthenticated') 401 'Unauthenticated read'
  $login = Invoke-Http -Label 'login' -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
  Assert-Status $login 200 'Login'
  if (!$login.Cookie -or !$login.Body.csrfToken) { throw 'Login returned no session.' }
  $sessionCookie = $login.Cookie
  $csrf = $login.Body.csrfToken
  if ($ValidatePreflight) {
    $preflightPath = '/api/v1/ecosystem/preflight'
    $installBody = '{"action":"install","package":"mwan3"}'
    Assert-Status (Invoke-Http -Label 'preflight-unauthenticated' -Path $preflightPath -Method POST -Body $installBody) 401 'Preflight authentication'
    Assert-Status (Invoke-Http -Label 'preflight-no-csrf' -Path $preflightPath -Method POST -Body $installBody -Cookie $sessionCookie) 403 'Preflight CSRF'
    Assert-Status (Invoke-Http -Label 'preflight-foreign-origin' -Path $preflightPath -Method POST -Body $installBody -Cookie $sessionCookie -Csrf $csrf -Origin 'http://other.invalid') 403 'Preflight same origin'
    Assert-Status (Invoke-Http -Label 'preflight-get' -Path $preflightPath -Cookie $sessionCookie) 405 'Preflight method'
    foreach ($bad in @('{"action":"install","package":"--force"}', '{"action":"install","package":"../x"}', '{"action":"install","package":"mwan3","trusted":true}')) {
      Assert-Status (Invoke-Http -Label 'preflight-invalid' -Path $preflightPath -Method POST -Body $bad -Cookie $sessionCookie -Csrf $csrf) 400 'Preflight input'
    }
    $missingCatalog = Invoke-Http -Label 'preflight-no-catalog' -Path $preflightPath -Method POST -Body $installBody -Cookie $sessionCookie -Csrf $csrf
    Assert-Status $missingCatalog 200 'Missing catalog report'
    if ($missingCatalog.Body.canExecute -ne $false -or 'catalogUnavailable' -notin $missingCatalog.Body.blockers) { throw "Missing catalog failed: $($missingCatalog.Json)" }
    $catalogManifest = Get-Content (Join-Path $projectRoot 'platform/openwrt/profiles/multi-uplink-artifacts.json') -Raw | ConvertFrom-Json
    $repoArgs = ''
    foreach ($repo in $catalogManifest.repositories) {
      if ($repo.id -notmatch '^[a-z]+$') { throw 'Invalid frozen repository id' }
      $localIndex = Join-Path $projectRoot ".tmp/openwrt-dependencies/multi-uplink/indexes/$($repo.index.localFilename)"
      if ((Get-FileHash -LiteralPath $localIndex -Algorithm SHA256).Hash.ToLowerInvariant() -ne $repo.index.sha256) { throw 'Frozen index mismatch' }
      $null = Invoke-Guest "mkdir -p /var/lib/elysium/package-catalog/$($repo.id)"
      Send-GuestFile $localIndex "/var/lib/elysium/package-catalog/$($repo.id)/packages.adb"
      $repoArgs += " --repository /var/lib/elysium/package-catalog/$($repo.id)/packages.adb"
    }
    $null = Invoke-Guest 'mkdir /tmp/package-review/empty-keys'
    $negativeTrust = (& ssh @sshArguments "apk --simulate --no-network --no-cache --repositories-file /dev/null --keys-dir /tmp/package-review/empty-keys $repoArgs add -- mwan3" 2>&1) -join "`n"
    $negativeTrustExit = $LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/preflight-empty-keys.txt",$negativeTrust,$utf8)
    if ($negativeTrustExit -eq 0 -or $negativeTrust -notmatch 'UNTRUSTED signature') { throw 'Empty keyring did not reject catalog signatures' }
    foreach ($case in @(@('install','mwan3'), @('upgrade','busybox'), @('remove','dropbear'))) {
      $body = @{action=$case[0];package=$case[1]} | ConvertTo-Json -Compress
      $report = Invoke-Http -Label "preflight-$($case[0])" -Path $preflightPath -Method POST -Body $body -Cookie $sessionCookie -Csrf $csrf
      Assert-Status $report 200 'Preflight report'
      [IO.File]::WriteAllText("$evidence/preflight-$($case[0]).json",$report.Json,$utf8)
      if ($report.Body.dependencyStatus -ne 'solved' -or $report.Body.canExecute -ne $false -or $report.Body.catalogStatus -ne 'verifiedFrozenIndexes' -or 'recoveryUnavailable' -notin $report.Body.blockers) {
        $diagnostic = (& ssh @sshArguments "apk --simulate --no-network --no-cache --no-progress --repositories-file /dev/null $repoArgs add -- mwan3" 2>&1) -join "`n"
        [IO.File]::WriteAllText("$evidence/preflight-diagnostic.txt",$diagnostic,$utf8)
        throw "Preflight report failed: $($report.Json)"
      }
      if ($case[0] -eq 'install' -and 'mwan3' -notin $report.Body.changes.package) { throw 'Install preview omitted target' }
      if ($case[0] -eq 'install') {
        if (@($report.Body.changes).Count -ne 23) { throw 'Frozen install closure changed' }
        foreach ($change in $report.Body.changes) {
          $expectedPackage = @($catalogManifest.artifacts | Where-Object { $_.name -eq $change.package -and $_.version -eq $change.toVersion })
          if ($expectedPackage.Count -ne 1 -or $change.action -ne 'install') { throw 'Preflight differs from frozen dependency closure' }
        }
      }
      if ($case[0] -eq 'upgrade' -and ('noChanges' -notin $report.Body.blockers -or @($report.Body.changes).Count -ne 0)) { throw 'Already-current upgrade must be no-op' }
      if ($case[0] -eq 'remove' -and 'coreSystemChange' -notin $report.Body.blockers) { throw 'Core removal protection missing' }
    }
    $notInstalled = Invoke-Http -Label 'preflight-upgrade-uninstalled' -Path $preflightPath -Method POST -Body '{"action":"upgrade","package":"mwan3"}' -Cookie $sessionCookie -Csrf $csrf
    Assert-Status $notInstalled 200 'Uninstalled upgrade report'
    if ('targetNotInstalled' -notin $notInstalled.Body.blockers) { throw 'Upgrade must not install an absent target' }
    $missingTarget = Invoke-Http -Label 'preflight-unsatisfiable' -Path $preflightPath -Method POST -Body '{"action":"install","package":"elysium-nonexistent-test-package"}' -Cookie $sessionCookie -Csrf $csrf
    Assert-Status $missingTarget 200 'Unsolvable report'
    if ('solverRejected' -notin $missingTarget.Body.blockers -or $missingTarget.Body.changes.Count -ne 0) { throw 'Solver failure was not closed' }
    $null = Invoke-Guest 'cp /var/lib/elysium/package-catalog/target/packages.adb /tmp/package-review/target.adb; printf corrupt > /var/lib/elysium/package-catalog/target/packages.adb'
    $corruptCatalog = Invoke-Http -Label 'preflight-corrupt-catalog' -Path $preflightPath -Method POST -Body $installBody -Cookie $sessionCookie -Csrf $csrf
    Assert-Status $corruptCatalog 200 'Corrupt catalog report'
    if ('catalogMismatch' -notin $corruptCatalog.Body.blockers -or $corruptCatalog.Body.canExecute -ne $false) { throw 'Catalog tampering not rejected' }
    $null = Invoke-Guest 'cp /tmp/package-review/target.adb /var/lib/elysium/package-catalog/target/packages.adb'
    $preflightContract = (& node (Join-Path $projectRoot 'tests/Validate-PackagePreflight.mjs') $evidence 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw "Preflight contract failed: $preflightContract" }
    $facts.preflight = $preflightContract | ConvertFrom-Json
  }
  $inventory = Invoke-Http -Label 'live-apk' -Cookie $sessionCookie
  Assert-Status $inventory 200 'Real installed inventory'
  [IO.File]::WriteAllText("$evidence/inventory.json",$inventory.Json,$utf8)
  $facts.packageCount = @($inventory.Body.packages).Count
  # Independent oracle from apk's own CLI; no refresh or install operations.
  $facts.apkQueryHelp = Invoke-Guest 'apk query --help 2>&1 || true'
  [IO.File]::WriteAllText("$evidence/apk-query-help.txt",$facts.apkQueryHelp,$utf8)
  $oracleJson = Invoke-Guest 'apk --network=no --repositories-file /dev/null query --from installed --format json --fields name,version,arch,origin,depends,provides,contents "*"'
  [IO.File]::WriteAllText("$evidence/apk-query.json",$oracleJson,$utf8)
  $oracle = $oracleJson | ConvertFrom-Json -ErrorAction Stop
  $expected = @($oracle | ForEach-Object {
    if (!$_.name -or !$_.version -or !$_.arch) { throw 'Unexpected APK query identity fields.' }
    "$($_.name)`t$($_.version)`t$($_.arch)"
  })
  [IO.File]::WriteAllText("$evidence/expected.tsv",($expected -join "`n") + "`n",$utf8)
  $contractResult = (& node (Join-Path $projectRoot 'tests/Validate-PackageInventory.mjs') "$evidence/inventory.json" "$evidence/expected.tsv" "$evidence/apk-query.json" 2>&1) -join "`n"
  if ($LASTEXITCODE -ne 0) { throw "Contract/oracle comparison failed: $contractResult" }
  $facts.contract = $contractResult | ConvertFrom-Json
  foreach ($method in @('POST','PUT','DELETE')) {
    Assert-Status (Invoke-Http -Label "reject-$method" -Method $method -Body '{}' -Cookie $sessionCookie -Csrf $csrf) 405 "Read-only $method"
  }
  if ($ValidateArtifacts) {
    $probe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-artifact-probe'
    $facts.artifactProbeSha256 = (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
    Send-GuestFile $probe '/tmp/package-review/package-artifact-probe'
    if ((Invoke-Guest 'sha256sum /tmp/package-review/package-artifact-probe | cut -d" " -f1') -ne $facts.artifactProbeSha256) { throw 'Artifact probe upload mismatch.' }
    $preview = Get-Content -LiteralPath "$evidence/preflight-install.json" -Raw | ConvertFrom-Json
    $plan = [ordered]@{ action=$preview.intent.action; package=$preview.intent.package; beforeFingerprint=$preview.stateFingerprint; changes=@($preview.changes) }
    [IO.File]::WriteAllText("$evidence/artifact-plan.json",($plan | ConvertTo-Json -Depth 8),$utf8)
    Send-GuestFile "$evidence/artifact-plan.json" '/tmp/package-review/artifact-plan.json'
    $null = Invoke-Guest 'mkdir -m 700 /root/package-artifact-cache; chmod 700 /tmp/package-review/package-artifact-probe'
    foreach ($change in $preview.changes) {
      $selected = @($catalogManifest.artifacts | Where-Object { $_.name -eq $change.package -and $_.version -eq $change.toVersion })
      if ($selected.Count -ne 1) { throw 'Artifact plan not frozen.' }
      $localPackage = Join-Path $projectRoot ".tmp/openwrt-dependencies/multi-uplink/packages/$($selected[0].filename)"
      if ((Get-FileHash -LiteralPath $localPackage -Algorithm SHA256).Hash.ToLowerInvariant() -ne $selected[0].sha256) { throw 'Cached artifact hash mismatch.' }
      Send-GuestFile $localPackage "/root/package-artifact-cache/$($selected[0].filename)"
    }
    # Preserve the actual format when a new inventory parser rejects the baseline.
    Receive-GuestFile '/lib/apk/db/installed' "$evidence/installed-database.txt"
    Receive-GuestFile '/lib/apk/db/scripts.tar.gz' "$evidence/installed-scripts.tar.gz"
    Receive-GuestFile '/lib/apk/db/triggers' "$evidence/installed-triggers.txt"
    $artifactReport = Invoke-Guest '/tmp/package-review/package-artifact-probe verify /root/package-artifact-probe /root/package-artifact-cache /tmp/package-review/artifact-plan.json'
    [IO.File]::WriteAllText("$evidence/artifact-probe.json",$artifactReport,$utf8)
    $report = $artifactReport | ConvertFrom-Json
    if ($report.status -ne 'PASS' -or @($report.checks).Count -ne 19 -or @($report.report.artifacts).Count -ne 23 -or $report.report.canExecute -ne $false -or $report.report.spaceScope -ne 'stagingOnly' -or $report.packageMutation -ne $false) { throw 'Artifact probe failed evidence contract.' }
    if ($report.recoveryPolicy.canExecute -ne $false -or $report.recoveryPolicy.requiredRecovery -ne 'isolatedSystemAndServiceRecovery' -or $report.recoveryPolicy.blockers -notcontains 'scriptIsolationRequired' -or @($report.recoveryPolicy.targetHooks).Count -eq 0) { throw 'Script recovery policy evidence invalid.' }
    $facts.scriptRecoveryPolicy = $report.recoveryPolicy
    if ($report.backup.scope -ne 'candidateFilesOnly' -or $report.backup.canExecute -ne $false -or $report.backup.files -lt 4) { throw 'Candidate backup evidence invalid.' }
    $facts.packageBackup = $report.backup
    if ($report.backupBudget.knownBudgetFits -ne $true -or $report.backupBudget.canExecute -ne $false -or $report.backupBudget.scope -ne 'candidateBackupAndIsolatedRestoreOnly' -or $report.backupBudget.contentBytes -ne $report.backup.contentBytes) { throw 'Candidate backup budget evidence invalid.' }
    $facts.candidateBackupBudget = $report.backupBudget
    $null = Invoke-Guest 'cp /tmp/package-review/package-artifact-probe /root/package-artifact-probe-bin; chmod 700 /root/package-artifact-probe-bin'
    if (@($report.assessment.packages).Count -ne 23 -or $report.assessment.canExecute -ne $false -or !$report.assessment.knownBudgetFits -or $report.assessment.recovery -ne 'unavailable' -or $report.assessment.blockers -notcontains 'scriptSideEffectsUnbounded') { throw 'Footprint assessment evidence contract failed.' }
    $facts.packageFootprint = $report.assessment
    $facts.artifactChecks = @($report.checks).Count
    $facts.artifactPayloadBytes = $report.report.payloadBytes
    $facts.artifactReservedBytes = $report.report.reservedBytes
    $negative = (& ssh @sshArguments 'apk --no-network --no-cache --repositories-file /dev/null --keys-dir /tmp/package-review/empty-keys --repository /root/package-artifact-probe/verified/packages.adb fetch --stdout --match package --from repositories -- mwan3-2.12.0-r3 > /dev/null' 2>&1) -join "`n"
    $negativeExit = $LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/artifact-empty-keys.txt",$negative,$utf8)
    if ($negativeExit -eq 0 -or $negative -notmatch 'UNTRUSTED signature') { throw 'Empty keys did not reject package trust chain.' }
    # Bypass our outer hash check deliberately: APK itself must reject a different,
    # structurally valid package substituted under the expected filename.
    $null = Invoke-Guest 'cp /root/package-artifact-cache/ip-tiny-6.18.0-r2.apk /root/package-artifact-probe/verified/mwan3-2.12.0-r3.apk'
    $substitution = (& ssh @sshArguments 'apk --no-network --no-cache --repositories-file /dev/null --keys-dir /etc/apk/keys --repository /root/package-artifact-probe/verified/packages.adb fetch --stdout --match package --from repositories -- mwan3-2.12.0-r3 > /dev/null' 2>&1) -join "`n"
    $substitutionExit = $LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/artifact-substitution.txt",$substitution,$utf8)
    if ($substitutionExit -eq 0) { throw 'APK accepted a substituted package identity.' }
    $null = Invoke-Guest 'cp /root/package-artifact-cache/mwan3-2.12.0-r3.apk /root/package-artifact-probe/verified/mwan3-2.12.0-r3.apk; apk --no-network --no-cache --repositories-file /dev/null --keys-dir /etc/apk/keys --repository /root/package-artifact-probe/verified/packages.adb fetch --stdout --match package --from repositories -- mwan3-2.12.0-r3 > /dev/null'
    $facts.artifactTrustNegatives = 2
    $installedProbe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-installed-probe'
    $facts.installedProbeSha256 = (Get-FileHash -LiteralPath $installedProbe -Algorithm SHA256).Hash.ToLowerInvariant()
    Send-GuestFile $installedProbe '/root/package-installed-probe-bin'
    if ((Invoke-Guest 'sha256sum /root/package-installed-probe-bin | cut -d" " -f1') -ne $facts.installedProbeSha256) { throw 'Installed probe upload mismatch.' }
    $null = Invoke-Guest 'chmod 700 /root/package-installed-probe-bin'
    $installedReport = Invoke-Guest '/root/package-installed-probe-bin verify /root/package-installed-probe /tmp/package-review/artifact-plan.json'
    [IO.File]::WriteAllText("$evidence/installed-backup.json",$installedReport,$utf8)
    $report = $installedReport | ConvertFrom-Json
    if ($report.status -ne 'PASS' -or @($report.checks).Count -ne 18 -or $report.scope.canExecute -ne $false -or $report.backup.files -le 4 -or $report.packageMutation -ne $false -or $report.linkBackup.symlinks -le 0 -or $report.linkBackup.canExecute -ne $false -or $report.linkBackup.extendedAttributeBytes -le 0) { throw 'Installed backup evidence invalid.' }
    if ($report.recoveryPolicy.installed.installedPackages -ne $facts.packageCount -or $report.commitHookPolicy.canExecute -ne $false -or @($report.commitHookPolicy.commitHooks).Count -eq 0 -or $report.commitHookPolicy.blockers -notcontains 'scriptIsolationRequired') { throw 'Installed script recovery evidence invalid.' }
    if ($report.budget.knownBudgetFits -ne $true -or $report.budget.canExecute -ne $false -or $report.shortBudget.knownBudgetFits -ne $false -or $report.budget.contentBytes -ne $report.backup.contentBytes) { throw 'Installed budget evidence invalid.' }
    $facts.installedBackup = $report
    if ($BackupTestBinaryPath) {
      $facts.backupTestBinarySha256 = (Get-FileHash -LiteralPath $BackupTestBinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
      $facts.backupTestStorageBefore = Invoke-Guest 'df -k /root /tmp'
      Send-GuestFile $BackupTestBinaryPath '/tmp/package-backup-tests'
      if ((Invoke-Guest 'sha256sum /tmp/package-backup-tests | cut -d" " -f1') -ne $facts.backupTestBinarySha256) { throw 'Backup tests upload mismatch.' }
      $null = Invoke-Guest 'chmod 700 /tmp/package-backup-tests'
      $loaderView = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-backup-tests package_candidate_bundle::launcher::dependencies::view::tests::actual_private_loader_view_ignores_host_search_configuration_and_stays_readonly --exact --ignored --test-threads=1' 2>&1) -join "`n").Trim()
      $loaderViewExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-launcher-view-actual.txt", $loaderView, $utf8)
      if ($loaderViewExit -ne 0 -or $loaderView -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw "Actual private launcher loader view failed: $loaderView" }
      $facts.packageLauncherActualViewTests = 1
      $testOutput = ((& ssh @sshArguments 'chmod 700 /tmp/package-backup-tests; ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_backup --skip package_backup::effects:: --skip package_backup::preparation_memory_tests:: --skip package_backup::path_expansion_tests:: --skip package_backup::borrowed_scan_tests:: --skip package_backup::discard_stream_tests:: --skip package_backup::private_stream_tests:: --skip package_backup::manifest_output_tests:: --skip verification_scans_fit_without_a_second_full_payload_set --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $testExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/backup-attributes-tests.txt", $testOutput, $utf8)
      if ($testExit -ne 0 -or $testOutput -notmatch 'test result: ok\. 31 passed; 0 failed; 0 ignored;' -or !$testOutput.Contains('source_snapshot_reads_selected_inode_after_replacement')) { throw "Backup attribute test coverage incomplete: $testOutput" }
      $facts.backupAttributeTests = 31
      $manifestReaderProof = [regex]::Matches($testOutput, 'manifest_authenticated_reader_proof=(\{[^\r\n]*\})')
      if ($manifestReaderProof.Count -ne 1) { throw 'Authenticated manifest reader proof missing or duplicate.' }
      $manifestReaderProof = $manifestReaderProof[0].Groups[1].Value | ConvertFrom-Json
      if ($manifestReaderProof.status -ne 'PASS_AUTHENTICATED_MANIFEST_READER_ONLY' -or $manifestReaderProof.canonicalComparisons -ne 26 -or $manifestReaderProof.malformedComparisons -ne 8 -or $manifestReaderProof.changedChunkRefusals -ne 4 -or $manifestReaderProof.lengthChangeRefusals -ne 4 -or $manifestReaderProof.readChunkBytes -ne 8192 -or $manifestReaderProof.maximumChunkHashRequestBytes -ne 32768 -or !$manifestReaderProof.wholeTrustedHashBeforeParsing -or !$manifestReaderProof.chunkHashBeforeBytesExposed -or !$manifestReaderProof.originalPublicOpenAndVerifiedReceiptPassed -or !$manifestReaderProof.handlesUnchanged -or $manifestReaderProof.sourceWritersExcluded -or $manifestReaderProof.physicalMemoryMeasured -or $manifestReaderProof.fullTransactionMemoryBudget -or $manifestReaderProof.canExecute) { throw 'Authenticated manifest reader checks incomplete.' }
      $facts.manifestAuthenticatedReaderProof = $manifestReaderProof
      $hardlinkProof = [regex]::Matches($testOutput, 'hardlink_memory_proof=(\{[^\r\n]*\})')
      if ($hardlinkProof.Count -ne 1 -or !$testOutput.Contains('package_backup::tests::hardlink_backup_and_reconstruction_fit_without_duplicate_payload_allocations')) { throw 'Hardlink bounded-memory subprocess proof missing or duplicate.' }
      $hardlinkProof = $hardlinkProof[0].Groups[1].Value | ConvertFrom-Json
      if ($hardlinkProof.status -ne 'PASS' -or $hardlinkProof.links -ne 32 -or $hardlinkProof.uniqueContentBytes -ne 1048576 -or $hardlinkProof.duplicatePayloadAllocations -ne 0 -or !$hardlinkProof.wholeDuplicateGroupAllocationRefused -or !$hardlinkProof.originalBackupCaptured -or !$hardlinkProof.reopened -or !$hardlinkProof.reconstructed -or $hardlinkProof.restoredLinkCount -ne 32 -or $hardlinkProof.fullTransactionMemoryBudget) { throw 'Hardlink bounded-memory backup/reconstruction incomplete.' }
      $facts.hardlinkMemoryProbe = $hardlinkProof
      $metadataProofs = [regex]::Matches($testOutput, 'manifest_metadata_preflight_proof=(\{[^\r\n]*\})')
      if ($metadataProofs.Count -ne 2) { throw 'Metadata preflight proof missing or duplicate.' }
      $metadataCases = @{}
      foreach ($match in $metadataProofs) {
        $proof = $match.Groups[1].Value | ConvertFrom-Json
        if ($proof.mode -notin @('paths','encoding') -or $metadataCases.ContainsKey($proof.mode) -or $proof.status -ne 'PASS' -or $proof.maxManifestBytes -ne 8388608 -or !$proof.largeAllocationRefused -or !$proof.destinationAbsent -or $proof.fullTransactionMemoryBudget) { throw 'Metadata preflight behavior incomplete.' }
        if (($proof.mode -eq 'paths' -and ($proof.paths -ne 3000 -or $proof.rawPathBytes -ne 9237000 -or $proof.extraAddressSpace -ne 1048576)) -or ($proof.mode -eq 'encoding' -and ($proof.paths -ne 1100 -or $proof.rawPathBytes -ne 4429700 -or $proof.extraAddressSpace -ne 16777216))) { throw 'Metadata preflight original limits differ.' }
        $metadataCases[$proof.mode] = $proof
      }
      $facts.manifestMetadataPreflight = $metadataCases
      $expansionOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_backup::path_expansion_tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $expansionExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/owned-path-expansion-tests.txt", $expansionOutput, $utf8)
      if ($expansionExit -ne 0 -or $expansionOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Owned path expansion test incomplete.' }
      $expansionMatches = [regex]::Matches($expansionOutput, 'owned_path_expansion_proof=(\{[^\r\n]*\})')
      if ($expansionMatches.Count -ne 1) { throw 'Exactly one owned path expansion proof required.' }
      $expansionProof = $expansionMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($expansionProof.status -ne 'PASS' -or $expansionProof.scope -ne 'ownedBackupPathExpansionRequestOnly' -or $expansionProof.equivalentCases -ne 140 -or $expansionProof.paths -ne 2048 -or $expansionProof.expandedPaths -ne 2060 -or $expansionProof.rawPathBytes -ne 6305792 -or $expansionProof.maxManifestBytes -ne 8388608 -or $expansionProof.maxPaths -ne 16384 -or $expansionProof.extraAddressSpace -ne 1048576 -or $expansionProof.expandedPathsSha256 -notmatch '^[a-f0-9]{64}$' -or $expansionProof.originalCloneAllocationFailureSha256 -notmatch '^[a-f0-9]{64}$' -or $expansionProof.fullTransactionMemoryBudget -or $expansionProof.physicalMemoryBoundMeasured -or $expansionProof.canExecute) { throw 'Owned path expansion bounds differ.' }
      foreach ($field in @('originalCloneAborted', 'ownedExpansionCompleted', 'originalPathStringsReused', 'coreDisabled')) { if ($expansionProof.$field -ne $true) { throw "Owned path expansion proof missing: $field" } }
      if ($expansionProof.child.expandedPathsSha256 -ne $expansionProof.expandedPathsSha256 -or $expansionProof.child.originalPathStringsReused -ne $true -or $expansionProof.child.extraAddressSpace -ne 1048576) { throw 'Owned path expansion child proof not bound.' }
      $facts.ownedPathExpansionTests = 1
      $facts.ownedPathExpansionProof = $expansionProof
      $borrowedScanOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_backup::borrowed_scan_tests:: --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $borrowedScanExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/borrowed-scan-paths-tests.txt", $borrowedScanOutput, $utf8)
      if ($borrowedScanExit -ne 0 -or $borrowedScanOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Borrowed full source verification test incomplete.' }
      $borrowedScanMatches = [regex]::Matches($borrowedScanOutput, 'borrowed_scan_paths_proof=(\{[^\r\n]*\})')
      if ($borrowedScanMatches.Count -ne 1) { throw 'Exactly one borrowed scan proof required.' }
      $borrowedScanProof = $borrowedScanMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($borrowedScanProof.status -ne 'PASS' -or $borrowedScanProof.scope -ne 'fullSourceVerificationIntermediatePathsOnly' -or $borrowedScanProof.equivalentCases -ne 128 -or $borrowedScanProof.files -ne 2048 -or $borrowedScanProof.expandedPaths -ne 2060 -or $borrowedScanProof.extraAddressSpace -ne 10485760 -or $borrowedScanProof.maxManifestBytes -ne 8388608 -or $borrowedScanProof.maxPaths -ne 16384 -or $borrowedScanProof.legacyAllocationFailureSha256 -notmatch '^[a-f0-9]{64}$' -or $borrowedScanProof.physicalMemoryBoundMeasured -or $borrowedScanProof.fullTransactionMemoryBudget -or $borrowedScanProof.canExecute) { throw 'Borrowed scan proof scope invalid.' }
      foreach ($field in @('actualFilesystem', 'legacyClonedVerificationAborted', 'borrowedFullVerificationCompleted', 'originalOrderAndDedupPreserved', 'sourceMutationRefused', 'originalEntriesUnchanged', 'coreDisabled')) { if ($borrowedScanProof.$field -ne $true) { throw "Borrowed scan proof missing: $field" } }
      if ($borrowedScanProof.child.expandedPaths -ne 2060 -or $borrowedScanProof.child.rawPathBytes -ne 6325748 -or $borrowedScanProof.child.extraAddressSpace -ne 10485760 -or $borrowedScanProof.child.entriesSha256 -notmatch '^[a-f0-9]{64}$' -or $borrowedScanProof.child.originalStringPointersPreserved -ne $true -or $borrowedScanProof.child.originalTargetsRetained -ne $true -or $borrowedScanProof.child.newEntriesStillIndependentlyScanned -ne $true) { throw 'Borrowed scan child proof invalid.' }
      $facts.borrowedScanPathsTests = 1
      $facts.borrowedScanPathsProof = $borrowedScanProof
      $discardStreamOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_backup::discard_stream_tests:: --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $discardStreamExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/discard-source-stream-tests.txt", $discardStreamOutput, $utf8)
      if ($discardStreamExit -ne 0 -or $discardStreamOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Discard source stream test incomplete.' }
      $discardStreamMatches = [regex]::Matches($discardStreamOutput, 'discard_source_stream_proof=(\{[^\r\n]*\})')
      if ($discardStreamMatches.Count -ne 1) { throw 'Exactly one discard source stream proof required.' }
      $discardStreamProof = $discardStreamMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($discardStreamProof.status -ne 'PASS' -or $discardStreamProof.scope -ne 'discardBackupSourceBodyReadOnly' -or $discardStreamProof.readerEquivalenceCases -ne 18 -or $discardStreamProof.maximumFileBytes -ne 16777216 -or $discardStreamProof.maximumTotalBytes -ne 67108864 -or $discardStreamProof.physicalPeakMeasured -or $discardStreamProof.fullTransactionMemoryBudget -or $discardStreamProof.canExecute) { throw 'Discard stream proof scope invalid.' }
      foreach ($field in @('exactTotalAcceptedBothModes', 'oneByteOverTotalRefusedBothModes', 'hardlinkAndSymlinkEntriesUnchanged', 'sameReadCursorAndEofErrors', 'preparationAdmissionUnchanged', 'recoveryAdmissionNotAdded', 'retainedCaptureStillOwnsBody')) { if ($discardStreamProof.$field -ne $true) { throw "Discard stream proof missing: $field" } }
      if ($discardStreamProof.child.fileBytes -ne 16777216 -or $discardStreamProof.child.extraAddressSpace -ne 1048576 -or $discardStreamProof.child.originalCompleteAllocationControlledError -ne 'backupIoFailed' -or $discardStreamProof.child.sha256 -ne '080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e' -or $discardStreamProof.child.discardedPayloadCapacity -ne 0) { throw 'Discard stream child bounds invalid.' }
      foreach ($field in @('streamedFullSourceScanCompleted', 'sourceMetadataUnchanged', 'handlesUnchanged', 'coreDisabled')) { if ($discardStreamProof.child.$field -ne $true) { throw "Discard stream child missing: $field" } }
      $facts.discardSourceStreamTests = 1
      $facts.discardSourceStreamProof = $discardStreamProof
      # Use the existing disposable 512MiB preparation disk temporarily. The
      # original ~100MiB guest root cannot hold this 64MiB backup plus restore.
      # Return the volume empty and unmounted before its original tests run.
      $privateVolumeDevice=Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-preparation ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
      if($privateVolumeDevice -notmatch '^vd[a-z]+$'){throw 'One original 512MiB preparation volume required for private backup tests'}
      $null=Invoke-Guest "set -e; ! grep -q '^/dev/$privateVolumeDevice ' /proc/mounts; mkdir -m 700 /root/package-backup-volume; mount -t ext4 -o nosuid,nodev,noexec /dev/$privateVolumeDevice /root/package-backup-volume; mkdir -m 700 /root/package-backup-volume/fixtures"
      $facts.privateBackupTestStorageBefore=Invoke-Guest 'df -k /root/package-backup-volume; grep " /root/package-backup-volume " /proc/mounts'
      $privateStreamOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root/package-backup-volume/fixtures /tmp/package-backup-tests package_backup::private_stream_tests:: --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $privateStreamExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/private-backup-stream-tests.txt", $privateStreamOutput, $utf8)
      $null=Invoke-Guest 'set -e; test -z "$(ls -A /root/package-backup-volume/fixtures)"; rmdir /root/package-backup-volume/fixtures; sync; umount /root/package-backup-volume; rmdir /root/package-backup-volume; ! grep -q " /root/package-backup-volume " /proc/mounts'
      $facts.privateBackupTestVolumeReturnedEmptyAndUnmounted=$true
      if ($privateStreamExit -ne 0 -or $privateStreamOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw 'Private backup stream test incomplete.' }
      $privateStreamMatches = [regex]::Matches($privateStreamOutput, 'private_backup_stream_proof=(\{[^\r\n]*\})')
      if ($privateStreamMatches.Count -ne 1) { throw 'Exactly one private backup stream proof required.' }
      $privateStreamProof = $privateStreamMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($privateStreamProof.status -ne 'PASS' -or $privateStreamProof.scope -ne 'persistedBackupDiscardVerificationOnly' -or $privateStreamProof.privateLengthEquivalenceCases -ne 18 -or $privateStreamProof.privateMetadataRefusalCases -ne 8 -or $privateStreamProof.corruptionCasesBeforeDestination -ne 4 -or ($privateStreamProof.legacySchemasReopened -join ',') -ne '1,2,3,4,5' -or $privateStreamProof.maximumFileBytes -ne 16777216 -or $privateStreamProof.maximumTotalBytes -ne 67108864 -or $privateStreamProof.maximumManifestBytes -ne 8388608 -or $privateStreamProof.physicalPeakMeasured -or $privateStreamProof.fullTransactionMemoryBudget -or $privateStreamProof.canExecute) { throw 'Private backup stream proof scope invalid.' }
      foreach ($field in @('trustedManifestHashRechecked','retainedBodiesVerifiedBeforeWrites','manifestParseStillOwnsBoundedRaw','recoveryAdmissionNotAdded','privateOwnerRefusalExercised','heldDirectoryLockRefusalPreserved')) { if ($privateStreamProof.$field -ne $true) { throw "Private backup stream proof missing: $field" } }
      if ($privateStreamProof.child.fileBytes -ne 16777216 -or $privateStreamProof.child.extraAddressSpace -ne 1048576 -or $privateStreamProof.child.originalCompleteAllocationControlledError -ne 'backupIoFailed' -or $privateStreamProof.child.sha256 -ne '080acf35a507ac9849cfcba47dc2ad83e01b75663a516279c8b9d243b719643e' -or $privateStreamProof.child.manifestSha256 -notmatch '^[a-f0-9]{64}$' -or $privateStreamProof.child.discardedPayloadCapacity -ne 0) { throw 'Private backup stream child bounds invalid.' }
      foreach ($field in @('trustedReopenAndVerifiedReceiptCompleted','privateAndSourceMetadataUnchanged','handlesUnchanged','restoredAfterOriginalAddressLimit','coreDisabled')) { if ($privateStreamProof.child.$field -ne $true) { throw "Private backup stream child missing: $field" } }
      if ($privateStreamProof.heldDirectoryLockErrno -ne 11) { throw 'Original held directory flock refusal missing.' }
      $overflowMatches = [regex]::Matches($privateStreamOutput, 'retained_overflow_stream_proof=(\{[^\r\n]*\})')
      if($overflowMatches.Count -ne 1){throw 'One retained overflow source proof required'}
      $overflowProof=$overflowMatches[0].Groups[1].Value|ConvertFrom-Json
      if($overflowProof.status -ne 'PASS' -or $overflowProof.scope -ne 'retainedAggregateOverflowRequestOnly' -or $overflowProof.maximumFileBytes -ne 16777216 -or $overflowProof.maximumTotalBytes -ne 67108864 -or $overflowProof.child.extraAddressSpace -ne 75497472 -or $overflowProof.child.acceptedBodyBytes -ne 67108864 -or $overflowProof.child.referenceRetainingFiveBodiesError -ne 'backupIoFailed' -or $overflowProof.child.overflowError -ne 'backupTooLarge' -or $overflowProof.physicalMemoryMeasured -or $overflowProof.fullTransactionMemoryBudget -or $overflowProof.canExecute){throw 'Retained overflow request proof differs'}
      foreach($field in @('sourceAdmissionNotLowered','recoveryAdmissionNotAdded')){if($overflowProof.$field -ne $true){throw 'Original admission boundary missing'}}
      foreach($field in @('originalCollectExecuted','sourceMetadataUnchanged','handlesUnchanged','addressLimitRestored','coreDisabled')){if($overflowProof.child.$field -ne $true){throw 'Retained overflow source/handle proof missing'}}
      $facts.retainedOverflowStreamProof=$overflowProof
      $layoutMatches=[regex]::Matches($privateStreamOutput,'backup_layout_content_proof=(\{[^\r\n]*\})')
      if($layoutMatches.Count -ne 1){throw 'One regular-content and link-layout proof required'}
      $layoutProof=$layoutMatches[0].Groups[1].Value|ConvertFrom-Json
      if($layoutProof.status -ne 'PASS' -or $layoutProof.scope -ne 'regularContentSeparateFromLinkAllocation' -or $layoutProof.regularBodyBytes -ne 67108864 -or $layoutProof.singleFileLimit -ne 16777216 -or $layoutProof.hardlinks -ne 1 -or $layoutProof.symlinks -ne 1 -or $layoutProof.linkTargetBytes -ne 3 -or $layoutProof.backupInodes -ne 8 -or $layoutProof.restoreInodes -ne 7 -or $layoutProof.canExecute -or $layoutProof.physicalMemoryMeasured -or $layoutProof.fullTransactionMemoryBudget){throw 'Regular content/link allocation boundary differs'}
      foreach($field in @('linkAllocationReservesPreserved','sourceIdentitiesUnchanged','reconstructionCompleted','overTotalRejectedBeforeDestination')){if($layoutProof.$field -ne $true){throw 'Regular content/link layout proof incomplete'}}
      $facts.backupLayoutContentProof=$layoutProof
      $facts.privateBackupStreamTests = 3
      $facts.privateBackupStreamProof = $privateStreamProof
      $manifestOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_backup::manifest_output_tests:: --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $manifestOutputExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/manifest-output-stream-tests.txt", $manifestOutput, $utf8)
      if ($manifestOutputExit -ne 0 -or $manifestOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Manifest publication output test incomplete.' }
      $manifestOutputMatches = [regex]::Matches($manifestOutput, 'manifest_output_stream_proof=(\{[^\r\n]*\})')
      if ($manifestOutputMatches.Count -ne 1) { throw 'Exactly one manifest output proof required.' }
      $manifestOutputProof = $manifestOutputMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($manifestOutputProof.status -ne 'PASS' -or $manifestOutputProof.scope -ne 'canonicalManifestPublicationOutputOnly' -or $manifestOutputProof.canonicalEquivalenceCases -ne 256 -or ($manifestOutputProof.schemas -join ',') -ne '1,2,3,4,5' -or $manifestOutputProof.maximumManifestBytes -ne 8388608 -or $manifestOutputProof.fixedScratchBytes -ne 8192 -or $manifestOutputProof.physicalPeakMeasured -or $manifestOutputProof.fullTransactionMemoryBudget -or $manifestOutputProof.canExecute -or $manifestOutputProof.children.Count -ne 2) { throw 'Manifest output scope invalid.' }
      foreach($field in @('shortWriteAndInterruptedHandled','zeroWriteEnospcFlushRefused','exactExpectedSizeRequired','existingCreateFallocateSpaceInodeRulesPreserved','fullCaptureUnrestrictedPassed','overManifestLimitRefusedBeforeFileOrBackupCreation')) { if($manifestOutputProof.$field -ne $true){ throw "Manifest output proof missing: $field" } }
      $manifestOld=$manifestOutputProof.children[0];$manifestNew=$manifestOutputProof.children[1]
      if($manifestOld.mode -ne 'old' -or $manifestOld.signal -ne 6 -or $manifestOld.stderrSha256 -notmatch '^[a-f0-9]{64}$' -or $manifestNew.manifestBytes -ne 6621678 -or $manifestNew.entries -ne 2062 -or $manifestNew.missingTargets -ne 2048 -or $manifestNew.manifestSha256 -ne 'c9b36b86625f73c0177b9f4a8b223f9b818fd28db6e6093eb225c568eccf398d' -or $manifestNew.extraAddressSpace -ne 1048576 -or $manifestNew.fixedScratchBytes -ne 8192 -or $manifestNew.bodyPayloadBytes -ne 0) {throw 'Manifest output old/new bounds invalid.'}
      foreach($field in @('actualProductionCollector','sourceReadOnly','privateModeOwnerSingleLink','filePhysicallyPreallocated','fileAndDirectorySynced','privateDigestReadbackMatched','verifiedReceiptAfterOriginalLimit','handlesUnchanged','coreDisabled')) { if($manifestNew.$field -ne $true){throw "Manifest output child missing: $field"} }
      $facts.manifestOutputStreamTests=1
      $facts.manifestOutputStreamProof=$manifestOutputProof
      $outputLayout=((& ssh @sshArguments '/tmp/package-backup-tests package_workspace_mount::output_memory::tests:: --nocapture --test-threads=1' 2>&1) -join "`n").Trim()
      $outputLayoutExit=$LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-backup-output-layout-tests.txt",$outputLayout,$utf8)
      if($outputLayoutExit -ne 0 -or $outputLayout -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;' -or !$outputLayout.Contains('held_file_layout_binds_original_inode_and_preserves_shared_offset') -or !$outputLayout.Contains('output_loop_identity_refuses_direct_io_offsets_nested_and_changed_backing')){throw 'Output layout memory checks incomplete'}
      $facts.backupOutputLayoutTests=3
      $publicationOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_candidate_bundle::publication_capacity_tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $publicationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/bundle-publication-capacity-tests.txt", $publicationOutput, $utf8)
      if ($publicationExit -ne 0 -or $publicationOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Bundle publication capacity test incomplete.' }
      $publicationMatches = [regex]::Matches($publicationOutput, 'bundle_publication_capacity_proof=(\{[^\r\n]*\})')
      if ($publicationMatches.Count -ne 1) { throw 'Exactly one bundle publication capacity proof required.' }
      $publicationProof = $publicationMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($publicationProof.status -ne 'PASS' -or $publicationProof.scope -ne 'heldBundleParentPublicationCapacityOnly' -or @($publicationProof.cases).Count -ne 2 -or $publicationProof.originalConfigurationLimitsPreserved -ne $true -or $publicationProof.actualFilesystems -ne $true -or $publicationProof.physicalReservation -or $publicationProof.fullTransactionMemoryBudget -or $publicationProof.canExecute) { throw 'Bundle publication capacity scope invalid.' }
      $publicationModes = @{}
      foreach ($case in $publicationProof.cases) {
        if ($case.mode -notin @('bytes', 'inodes') -or $publicationModes.ContainsKey($case.mode) -or $case.configurationBytes -ne 65536 -or $case.diagnosticsBytes -ne 1081344 -or $case.metadataUnits -ne 8 -or $case.newInodes -ne 6 -or $case.freeFloorBytes -ne 16777216 -or $case.inodeFloor -ne 128 -or $case.requiredInodes -ne 134 -or $case.availableBytes -lt (1081344 + 16777216) -or $case.availableInodes -lt 129) { throw 'Bundle publication capacity bounds differ.' }
        if (($case.mode -eq 'bytes' -and ($case.availableBytes -ge $case.requiredBytes -or $case.availableInodes -lt $case.requiredInodes)) -or ($case.mode -eq 'inodes' -and ($case.availableBytes -lt $case.requiredBytes -or $case.availableInodes -ge $case.requiredInodes))) { throw 'Bundle publication shortage is not independent.' }
        foreach ($field in @('legacyDiagnosticOnlyWouldFit', 'refusedBeforePublication', 'parentUnchanged', 'readmittedOriginalPublication', 'allFourDiagnosticSlotsValidated', 'diagnosticsPhysicallyAllocated', 'existingTargetUnchanged')) { if ($case.$field -ne $true) { throw "Bundle publication capacity proof missing: $field" } }
        $publicationModes[$case.mode] = $case
      }
      $facts.bundlePublicationCapacityTests = 1
      $facts.bundlePublicationCapacityProof = $publicationProof
      $treeOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_candidate_tree --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $treeExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/candidate-tree-tests.txt", $treeOutput, $utf8)
      if ($treeExit -ne 0 -or $treeOutput -notmatch 'test result: ok\. 8 passed; 0 failed; 0 ignored;') { throw "Candidate tree test coverage incomplete: $treeOutput" }
      $facts.candidateTreeTests = 8
      $jointProofMatches = [regex]::Matches($treeOutput, 'joint_recovery_target_proof=(\{[^\r\n]*\})')
      if ($jointProofMatches.Count -ne 1) { throw 'Exactly one held recovery filesystem proof required.' }
      $jointProof = $jointProofMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($jointProof.status -ne 'PASS' -or $jointProof.scope -ne 'heldRecoveryFilesystemCaptureOnly' -or $jointProof.sourceBytes -le 0 -or $jointProof.sourceBytes -gt 1048576 -or $jointProof.sourceDevice -eq $jointProof.recoveryDevice -or $jointProof.recoveryAvailableBytes -lt $jointProof.requiredRecoveryBytes -or $jointProof.requiredRecoveryBytes -ne ($jointProof.backupBytes + $jointProof.restoreBytes + 16777216) -or $jointProof.requiredRecoveryInodes -ne ($jointProof.backupInodes + $jointProof.restoreInodes + 128) -or $jointProof.freeFloorBytes -ne 16777216 -or $jointProof.inodeReserve -ne 128 -or $jointProof.canExecute -ne $false) { throw 'Held recovery filesystem budget bounds invalid.' }
      foreach ($field in @('sourceReadonly', 'legacySourceRefused', 'backupAndReconstructionCounted', 'sourceUnchanged', 'restoredHardlinksAndSymlink', 'lowRecoveryRefused', 'volatileBackupRefused', 'nonDirectoryRecoveryRefused')) { if ($jointProof.$field -ne $true) { throw "Held recovery filesystem proof missing: $field" } }
      $facts.jointRecoveryTargetProof = $jointProof
      $effectsOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_backup::effects::tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $effectsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/candidate-tree-effects-tests.txt", $effectsOutput, $utf8)
      if ($effectsExit -ne 0 -or $effectsOutput -notmatch 'test result: ok\. 6 passed; 0 failed; 0 ignored;') { throw "Candidate effects coverage incomplete: $effectsOutput" }
      $facts.candidateTreeEffectsTests = 6
      $treeProof = [regex]::Matches($treeOutput, 'manifest_tree_preflight_proof=(\{[^\r\n]*\})')
      if ($treeProof.Count -ne 1) { throw 'Actual tree metadata proof missing or duplicate.' }
      $treeProof = $treeProof[0].Groups[1].Value | ConvertFrom-Json
      if ($treeProof.status -ne 'PASS' -or $treeProof.filesCreated -ne 3000 -or $treeProof.rawFilePathBytes -ne 9237000 -or $treeProof.originalManifestLimitBytes -ne 8388608 -or $treeProof.error -ne 'candidateTreeTooLarge' -or !$treeProof.backupAbsent -or $treeProof.canExecute) { throw 'Actual tree metadata refusal incomplete.' }
      $facts.manifestTreePreflight = $treeProof
      $startupOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_recovery --test-threads=1' 2>&1) -join "`n").Trim()
      $startupExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-startup-tests.txt", $startupOutput, $utf8)
      if ($startupExit -ne 0 -or $startupOutput -notmatch 'test result: ok\. 11 passed; 0 failed; 0 ignored;' -or $startupOutput -notmatch 'operation_history_preserves_completed_upgrade_and_absent_target_changes \.\.\. ok') { throw "Package startup and operation history coverage incomplete: $startupOutput" }
      $facts.packageStartupTests = 11
      $candidateScopeOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_coordinator::candidate_tests --test-threads=1' 2>&1) -join "`n").Trim()
      $candidateScopeExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-scope-tests.txt", $candidateScopeOutput, $utf8)
      if ($candidateScopeExit -ne 0 -or $candidateScopeOutput -notmatch 'test result: ok\. 10 passed; 0 failed; 0 ignored;' -or $candidateScopeOutput -notmatch 'reviewed_admission_refuses_retained_history_before_native_or_catalog_access \.\.\. ok') { throw "Candidate scope coverage incomplete: $candidateScopeOutput" }
      $facts.packageCandidateScopeTests = 10
      $ownedOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_transaction_store::workload_tests --test-threads=1' 2>&1) -join "`n").Trim()
      $ownedExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-workload-binding-tests.txt", $ownedOutput, $utf8)
      if ($ownedExit -ne 0 -or $ownedOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw "Owned journal admission coverage incomplete: $ownedOutput" }
      $facts.packageWorkloadBindingTests = 1
      $workspaceDevice = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-workspace ] && [ "$(cat "$disk/size")" = 262144 ] && basename "$disk"; done; true'
      if ($workspaceDevice -notmatch '^vd[a-z]+$') { throw 'Workspace test disk identity ambiguous or missing.' }
      $null = Invoke-Guest "mkdir -m 700 /root/package-workspace-tests && mount -t ext4 -o nosuid,nodev,noexec /dev/$workspaceDevice /root/package-workspace-tests && chmod 700 /root/package-workspace-tests"
      $facts.workspaceTestVolume = Invoke-Guest 'df -k /root/package-workspace-tests'
      # The 16 MiB source, backup and reconstruction use this existing dedicated
      # 128 MiB disk, before the workspace suite. Do not spend native-root space.
      $scanMemoryOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_backup::tests::verification_scans_fit_without_a_second_full_payload_set --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $scanMemoryExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/backup-scan-memory-tests.txt", $scanMemoryOutput, $utf8)
      if ($scanMemoryExit -ne 0 -or $scanMemoryOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Actual bounded-memory backup scan failed.' }
      $scanMemoryProof = [regex]::Matches($scanMemoryOutput, 'backup_scan_memory_proof=(\{[^\r\n]*\})')
      if ($scanMemoryProof.Count -ne 1) { throw 'Backup scan memory proof missing or duplicate.' }
      $scanMemoryProof = $scanMemoryProof[0].Groups[1].Value | ConvertFrom-Json
      if ($scanMemoryProof.status -ne 'PASS' -or $scanMemoryProof.files -ne 16 -or $scanMemoryProof.bytesPerFile -ne 1048576 -or $scanMemoryProof.uniqueContentBytes -ne 16777216 -or $scanMemoryProof.assessmentContentBytes -ne 16777216 -or $scanMemoryProof.verificationPayloadBytesRetained -ne 0 -or !$scanMemoryProof.doublePayloadAllocationRefused -or !$scanMemoryProof.originalBackupCaptured -or !$scanMemoryProof.observationMatchesOriginalManifest -or !$scanMemoryProof.reopened -or !$scanMemoryProof.reconstructed -or $scanMemoryProof.contentSha256.Count -ne 16 -or $scanMemoryProof.fullTransactionMemoryBudget) { throw 'Backup scan memory lifecycle incomplete.' }
      $facts.backupScanMemoryTests = 1
      $facts.backupScanMemoryProbe = $scanMemoryProof

      $stateMemoryOutput = ((& ssh @sshArguments 'ELYSIUM_STATE_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_state::memory_tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $stateMemoryExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/candidate-state-memory-tests.txt", $stateMemoryOutput, $utf8)
      if ($stateMemoryExit -ne 0 -or $stateMemoryOutput -notmatch 'test result: ok\. 2 passed; 0 failed; 0 ignored;') { throw 'Candidate state memory and bounded reader coverage incomplete.' }
      $stateMemoryProof = [regex]::Matches($stateMemoryOutput, 'candidate_state_memory_proof=(\{[^\r\n]*\})')
      if ($stateMemoryProof.Count -ne 1) { throw 'Candidate state memory proof missing or duplicate.' }
      $stateMemoryProof = $stateMemoryProof[0].Groups[1].Value | ConvertFrom-Json
      if ($stateMemoryProof.status -ne 'PASS' -or $stateMemoryProof.scope -ne 'originalCandidateStateOnly' -or $stateMemoryProof.databaseBytes -ne 33554432 -or $stateMemoryProof.scriptsBytes -ne 16777216 -or $stateMemoryProof.triggerBytes -ne 1048576 -or $stateMemoryProof.worldBytes -ne 12 -or $stateMemoryProof.extraAddressSpace -ne 41943040 -or !$stateMemoryProof.combined49MiBAllocationRefused -or !$stateMemoryProof.twoCapturesAndExactUpgradeAssessment -or !$stateMemoryProof.fourExpectedHashesMatched -or !$stateMemoryProof.handlesUnchanged -or !$stateMemoryProof.coreDisabled -or $stateMemoryProof.fullTransactionMemoryBudget -or $stateMemoryProof.canExecute) { throw 'Candidate state memory lifecycle proof invalid.' }
      $facts.candidateStateMemoryTests = 2
      $facts.candidateStateMemoryProbe = $stateMemoryProof
      $payloadMetadataOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::payload_scope::tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $payloadMetadataExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/target-payload-metadata-tests.txt", $payloadMetadataOutput, $utf8)
      if ($payloadMetadataExit -ne 0 -or $payloadMetadataOutput -notmatch 'test result: ok\. 8 passed; 0 failed; 0 ignored;') { throw 'Frozen target payload metadata and protected destination coverage incomplete.' }
      $payloadMetadataProof = [regex]::Matches($payloadMetadataOutput, 'target_payload_metadata_proof=(\{[^\r\n]*\})')
      if ($payloadMetadataProof.Count -ne 1) { throw 'Target payload metadata proof missing or duplicate.' }
      $payloadMetadataProof = $payloadMetadataProof[0].Groups[1].Value | ConvertFrom-Json
      if ($payloadMetadataProof.status -ne 'PASS' -or $payloadMetadataProof.scope -ne 'compiledFrozenTargetPayloadMetadataOnly' -or $payloadMetadataProof.packages -ne 50 -or $payloadMetadataProof.regularFiles -ne 219 -or $payloadMetadataProof.symlinks -ne 10 -or $payloadMetadataProof.emptyFiles -ne 2 -or $payloadMetadataProof.bodyBytes -ne 4258894 -or $payloadMetadataProof.namedDirectoryRecords -ne 293 -or $payloadMetadataProof.effectsClassified -ne $false -or $payloadMetadataProof.sourceWritersExcluded -ne $false -or $payloadMetadataProof.canExecute -ne $false) { throw 'Target payload metadata proof differs.' }
      $facts.targetPayloadMetadataTests = 8
      $facts.targetPayloadMetadataProbe = $payloadMetadataProof
      $configurationOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::payload_scope::configuration::tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $configurationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/target-configuration-metadata-tests.txt", $configurationOutput, $utf8)
      $configurationProof = [regex]::Matches($configurationOutput, 'configuration_metadata_proof=(\{[^\r\n]*\})')
      if ($configurationExit -ne 0 -or $configurationOutput -notmatch 'test result: ok\. 6 passed; 0 failed; 0 ignored;' -or $configurationProof.Count -ne 1) { throw 'Authenticated target configuration metadata coverage incomplete.' }
      $configurationValue = $configurationProof[0].Groups[1].Value | ConvertFrom-Json
      if ($configurationValue.status -ne 'PASS' -or $configurationValue.scope -ne 'originalSealedInputsConfigurationMetadataOnly' -or $configurationValue.frozenPackages -ne 50 -or $configurationValue.declarationFiles -ne 2 -or $configurationValue.configurations -ne 3 -or $configurationValue.selectedRpcdConfigurations -ne 1 -or $configurationValue.selectedDefaultBytes -ne 167 -or $configurationValue.emptyRemovalConfigurations -ne 0 -or $configurationValue.configurationPolicyApproved -ne $false -or $configurationValue.sourceWritersExcluded -ne $false -or $configurationValue.canExecute -ne $false) { throw 'Authenticated configuration metadata proof differs.' }
      $facts.targetConfigurationMetadataTests = 6
      $facts.targetConfigurationMetadataProof = $configurationValue
      $relationViewOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_backup::effects::relation_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $relationViewExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/effect-borrowed-view-tests.txt", $relationViewOutput, $utf8)
      if ($relationViewExit -ne 0 -or $relationViewOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw 'Borrowed complete-tree relation views incomplete.' }
      $facts.effectBorrowedViewTests = 3
      $payloadRelationOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::payload_scope::relation_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $payloadRelationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/effect-target-relation-tests.txt", $payloadRelationOutput, $utf8)
      if ($payloadRelationExit -ne 0 -or $payloadRelationOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw 'Original target content/metadata relation coverage incomplete.' }
      $facts.effectTargetRelationTests = 3
      $classificationOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::effect_classification::tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $classificationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/effect-classification-tests.txt", $classificationOutput, $utf8)
      if ($classificationExit -ne 0 -or $classificationOutput -notmatch 'test result: ok\. 4 passed; 0 failed; 0 ignored;') { throw 'Original tree effect classification diagnostics incomplete.' }
      $facts.effectClassificationTests = 4
      $installedIndexOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_installed_scope::effect_index::tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $installedIndexExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/installed-effect-index-tests.txt", $installedIndexOutput, $utf8)
      if ($installedIndexExit -ne 0 -or $installedIndexOutput -notmatch 'test result: ok\. 6 passed; 0 failed; 0 ignored;') { throw 'Original installed path segment index coverage incomplete.' }
      $facts.installedEffectIndexTests = 6
      $installedRelationOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::effect_classification::installed_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $installedRelationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/installed-effect-relation-tests.txt", $installedRelationOutput, $utf8)
      if ($installedRelationExit -ne 0 -or $installedRelationOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw 'Original installed ownership and baseline relation coverage incomplete.' }
      $facts.installedEffectRelationTests = 3
      $attributeOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::payload_scope::metadata_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $attributeExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/payload-attribute-reasons-tests.txt", $attributeOutput, $utf8)
      if ($attributeExit -ne 0 -or $attributeOutput -notmatch 'test result: ok\. 2 passed; 0 failed; 0 ignored;') { throw 'Original target attribute reason coverage incomplete.' }
      $facts.payloadAttributeReasonTests = 2
      $attributeAggregateOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::effect_classification::metadata_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $attributeAggregateExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/effect-attribute-reasons-tests.txt", $attributeAggregateOutput, $utf8)
      if ($attributeAggregateExit -ne 0 -or $attributeAggregateOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Original effect attribute aggregate coverage incomplete.' }
      $facts.effectAttributeReasonTests = 1
      $flagRelations = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::effect_classification::flag_relations::tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $flagRelationsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/target-flag-relations-tests.txt", $flagRelations, $utf8)
      if ($flagRelationsExit -ne 0 -or $flagRelations -notmatch 'test result: ok\. 4 passed; 0 failed; 0 ignored;') { throw 'Original target flag relation coverage incomplete.' }
      $facts.targetFlagRelationTests = 4
      $flagEffects = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::effect_classification::flag_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      $flagEffectsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/target-flag-effects-tests.txt", $flagEffects, $utf8)
      if ($flagEffectsExit -ne 0 -or $flagEffects -notmatch 'test result: ok\. 2 passed; 0 failed; 0 ignored;') { throw 'Original target flag relation coverage incomplete.' }
      $facts.targetFlagEffectTests = 2
      $execImageCache = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_runtime::exec_guard::image_cache_tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $execImageCacheExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/exec-image-cache-tests.txt", $execImageCache, $utf8)
      $execImageProof = [regex]::Matches($execImageCache, 'exec_image_cache_proof=(\{[^\r\n]*\})')
      if ($execImageCacheExit -ne 0 -or $execImageCache -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $execImageProof.Count -ne 1) { throw 'Original readonly executable image reuse proof missing.' }
      $execImageValue = $execImageProof[0].Groups[1].Value | ConvertFrom-Json
      if ($execImageValue.status -ne 'PASS' -or $execImageValue.scope -ne 'originalReadonlyLoaderImageOnly' -or $execImageValue.imageBytes -ne 2097152 -or !$execImageValue.sameDigestCopyNotReused -or !$execImageValue.writableMountRefusedForCache -or !$execImageValue.changedSourceNotReused -or $execImageValue.canExecute -or $execImageValue.fullTransactionMemoryBudget) { throw 'Original readonly executable cache validation incomplete.' }
      if ($execImageValue.processReadAccountingAvailable -eq $true) {
        if ($null -eq $execImageValue.cacheReadRequestBytes -or $null -eq $execImageValue.fallbackReadRequestBytes -or $execImageValue.cacheReadRequestBytes -lt 0 -or $execImageValue.cacheReadRequestBytes -ge 16384 -or $execImageValue.fallbackReadRequestBytes -lt 2097152 -or $execImageValue.fallbackReadRequestBytes -ge 2162688) { throw 'Original readonly executable image read accounting incomplete.' }
      } elseif ($execImageValue.processReadAccountingAvailable -ne $false -or $null -ne $execImageValue.cacheReadRequestBytes -or $null -ne $execImageValue.fallbackReadRequestBytes) {
        throw 'Unavailable process read accounting must be reported explicitly without invented counters.'
      }
      $facts.execImageCacheTests = 1
      $facts.execImageCacheProof = $execImageValue
      # Reuse the mounted 128 MiB test disk; the parent removes its 32 MiB DB
      # and 14 MiB archive before the existing workspace suite starts.
      $policySourceOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::large_sources_prepare_without_a_whole_compressed_archive_copy --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $policySourceExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-source-memory-tests.txt", $policySourceOutput, $utf8)
      $policySourceProof = [regex]::Matches($policySourceOutput, 'policy_source_memory_proof=(\{[^\r\n]*\})')
      if ($policySourceExit -ne 0 -or $policySourceOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $policySourceProof.Count -ne 1) { throw 'Original worker source memory test incomplete.' }
      $policySourceProof = $policySourceProof[0].Groups[1].Value | ConvertFrom-Json
      if ($policySourceProof.status -ne 'PASS' -or $policySourceProof.scope -ne 'originalWorkerPolicySourcesOnly' -or $policySourceProof.databaseBytes -ne 33554432 -or $policySourceProof.compressedBytes -ne 14690589 -or $policySourceProof.extraAddressSpace -ne 39845888 -or !$policySourceProof.combinedSourceAllocationRefused -or !$policySourceProof.originalWorkerPolicySnapshot -or $policySourceProof.installedHooks -ne 7 -or !$policySourceProof.processSurvived -or !$policySourceProof.coreDisabled -or $policySourceProof.fullTransactionMemoryBudget) { throw 'Original worker source memory proof invalid.' }
      $sourceReaderOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::archive_input::tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $sourceReaderExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-source-reader-tests.txt", $sourceReaderOutput, $utf8)
      if ($sourceReaderExit -ne 0 -or $sourceReaderOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw 'Pinned compressed source reader coverage incomplete.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-source-memory-*" | wc -l').Trim() -ne '0') { throw 'Policy source fixture was not removed.' }
      $facts.policySourceTests = 4
      $facts.policySourceMemoryProof = $policySourceProof
      $databaseHeapOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::original_policy_database_heap_refusal_returns_without_aborting --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $databaseHeapExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-database-memory-tests.txt", $databaseHeapOutput, $utf8)
      $databaseHeapProof = [regex]::Matches($databaseHeapOutput, 'policy_database_heap_refusal_proof=(\{[^\r\n]*\})')
      if ($databaseHeapExit -ne 0 -or $databaseHeapOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $databaseHeapProof.Count -ne 1) { throw 'Original worker database heap refusal incomplete.' }
      $databaseHeapProof = $databaseHeapProof[0].Groups[1].Value | ConvertFrom-Json
      if ($databaseHeapProof.status -ne 'PASS' -or $databaseHeapProof.scope -ne 'originalWorkerPolicyDatabaseAllocationOnly' -or $databaseHeapProof.databaseBytes -ne 33554432 -or $databaseHeapProof.extraAddressSpace -ne 4194304 -or $databaseHeapProof.errno -ne 12 -or !$databaseHeapProof.wholeDatabaseAllocationRefused -or !$databaseHeapProof.originalWorkerPolicySnapshot -or !$databaseHeapProof.processSurvived -or !$databaseHeapProof.handlesUnchanged -or !$databaseHeapProof.sourceMetadataUnchanged -or !$databaseHeapProof.coreDisabled -or $databaseHeapProof.canExecute -or $databaseHeapProof.fullTransactionMemoryBudget) { throw 'Original worker database allocation proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-database-refusal-*" | wc -l').Trim() -ne '0') { throw 'Policy database fixture was not removed.' }
      $facts.policyDatabaseMemoryTests = 1
      $facts.policyDatabaseMemoryProof = $databaseHeapProof
      $toolsHeapOutput = ((& ssh @sshArguments 'ELYSIUM_PREPARATION_HEAP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests prepared_source_heap_refusal_returns_without_aborting --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $toolsHeapExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-preparation-tools-memory-tests.txt", $toolsHeapOutput, $utf8)
      $toolsHeapProofs = [regex]::Matches($toolsHeapOutput, 'preparation_heap_refusal_proof=(\{[^\r\n]*\})')
      if ($toolsHeapExit -ne 0 -or $toolsHeapOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;' -or $toolsHeapProofs.Count -ne 3) { throw 'Native and launcher heap refusal coverage incomplete.' }
      $toolsHeapProofs = @($toolsHeapProofs | ForEach-Object { $_.Groups[1].Value | ConvertFrom-Json })
      $toolsHeapScopes = @('originalNativeSnapshotHeapOnly','originalLauncherSnapshotHeapOnly','originalLauncherDependenciesHeapOnly')
      foreach ($proof in $toolsHeapProofs) {
        if ($proof.status -ne 'PASS' -or $proof.scope -notin $toolsHeapScopes -or $proof.sourceBytes -ne 7340032 -or $proof.extraAddressSpace -ne 4194304 -or $proof.errno -ne 12 -or !$proof.wholeSourceAllocationRefused -or !$proof.originalSnapshot -or !$proof.processSurvived -or !$proof.handlesUnchanged -or !$proof.sourceMetadataUnchanged -or !$proof.coreDisabled -or $proof.canExecute -or $proof.fullTransactionMemoryBudget) { throw 'Original preparation source heap proof invalid.' }
      }
      if (@($toolsHeapProofs.scope | Sort-Object -Unique).Count -ne 3) { throw 'Preparation heap proof scopes are not distinct.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-native-*" -o -name "elysium-launcher-*" | wc -l').Trim() -ne '0') { throw 'Native or launcher heap fixtures were not removed.' }
      $facts.preparationToolsMemoryTests = 3
      $facts.preparationToolsMemoryProofs = $toolsHeapProofs
      $sealedSourceOutput = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_PREPARATION_HEAP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests prepared_source_physical_pressure_refuses_and_readmits --ignored --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $sealedSourceExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-sealed-source-admission-tests.txt", $sealedSourceOutput, $utf8)
      $sealedSourceProofs = [regex]::Matches($sealedSourceOutput, 'sealed_source_admission_proof=(\{[^\r\n]*\})')
      if ($sealedSourceExit -ne 0 -or $sealedSourceOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;' -or $sealedSourceProofs.Count -ne 3) { throw 'Actual sealed source memory admission incomplete.' }
      $sealedSourceProofs = @($sealedSourceProofs | ForEach-Object { $_.Groups[1].Value | ConvertFrom-Json })
      $sealedSourceScopes = @('streamedNativePreparationSourceMemoryOnly','streamedLauncherPreparationSourceMemoryOnly','streamedLauncherDependenciesPreparationSourceMemoryOnly')
      foreach ($proof in $sealedSourceProofs) {
        if ($proof.status -ne 'PASS' -or $proof.scope -notin $sealedSourceScopes -or $proof.sourceBytes -ne 7340032 -or $proof.qaParentMemoryMax -ne 268435456 -or $proof.qaParentSwapMax -ne 0 -or $proof.leafMemoryMax -ne 'max' -or $proof.pressureBytes -ne 201326592 -or $proof.requiredFutureBytes -ne 81797120 -or $proof.operatingFloorBytes -ne 67108864 -or $proof.refused.captured -ne $false -or $proof.refused.errno -ne 12 -or !$proof.refused.addressSpaceAllocationPossible -or !$proof.refused.sourceInitiallyCold -or !$proof.refused.sourceUnreadOnRefusal -or !$proof.refused.handlesUnchanged -or !$proof.refused.sourceMetadataUnchanged -or $proof.accepted.captured -ne $true -or $proof.accepted.errno -ne $null -or !$proof.accepted.sourceInitiallyCold -or !$proof.accepted.handlesUnchanged -or !$proof.accepted.sourceMetadataUnchanged -or !$proof.pressureExitedAndReaped -or !$proof.temporaryGroupsRemoved -or !$proof.rootControllerRestored -or !$proof.coreDisabled -or $proof.productLimitsModified -or $proof.canExecute -or $proof.fullTransactionMemoryBudget) { throw 'Sealed source actual pressure proof invalid.' }
      }
      if (@($sealedSourceProofs.scope | Sort-Object -Unique).Count -ne 3) { throw 'Sealed source proof scopes are not distinct.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-native-*" -o -name "elysium-launcher-*" | wc -l').Trim() -ne '0') { throw 'Sealed source fixtures were not removed.' }
      $facts.sealedSourceAdmissionTests = 3
      $facts.sealedSourceAdmissionProofs = $sealedSourceProofs

      $streamedSourceOutput = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_PREPARATION_HEAP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_inputs::stream::tests::streamed_source_physical_pressure_refuses_and_readmits --exact --ignored --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $streamedSourceExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-streamed-source-admission-tests.txt",$streamedSourceOutput,$utf8)
      $streamedSourceProofs = [regex]::Matches($streamedSourceOutput,'sealed_source_admission_proof=(\{[^\r\n]*\})')
      if($streamedSourceExit -ne 0 -or $streamedSourceOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $streamedSourceProofs.Count -ne 1){throw 'Actual streamed-source pressure test incomplete'}
      $streamedSourceProof=$streamedSourceProofs[0].Groups[1].Value|ConvertFrom-Json
      if($streamedSourceProof.status -ne 'PASS' -or $streamedSourceProof.scope -ne 'privateObservedSourceStreamAdmissionOnly' -or $streamedSourceProof.sourceBytes -ne 1048576 -or $streamedSourceProof.sourceSha256 -ne 'bf63d8a95fcc2e64619813aae35fdcbe871fdd9264caa3f365eb3aed0f679129' -or $streamedSourceProof.requiredFutureBytes -ne 69214208 -or $streamedSourceProof.qaParentMemoryMax -ne 268435456 -or $streamedSourceProof.qaParentSwapMax -ne 0 -or $streamedSourceProof.leafMemoryMax -ne 'max' -or $streamedSourceProof.pressureBytes -ne 201326592 -or $streamedSourceProof.operatingFloorBytes -ne 67108864 -or $streamedSourceProof.refused.captured -or $streamedSourceProof.refused.errno -ne 12 -or !$streamedSourceProof.refused.addressSpaceAllocationPossible -or !$streamedSourceProof.refused.sourceInitiallyCold -or !$streamedSourceProof.refused.sourceUnreadOnRefusal -or !$streamedSourceProof.refused.handlesUnchanged -or !$streamedSourceProof.refused.sourceMetadataUnchanged -or !$streamedSourceProof.accepted.captured -or $streamedSourceProof.accepted.errno -ne $null -or !$streamedSourceProof.accepted.sourceInitiallyCold -or !$streamedSourceProof.accepted.handlesUnchanged -or !$streamedSourceProof.accepted.sourceMetadataUnchanged -or !$streamedSourceProof.pressureExitedAndReaped -or !$streamedSourceProof.temporaryGroupsRemoved -or !$streamedSourceProof.rootControllerRestored -or !$streamedSourceProof.coreDisabled -or $streamedSourceProof.productLimitsModified -or $streamedSourceProof.canExecute -or $streamedSourceProof.fullTransactionMemoryBudget -or $streamedSourceProof.memoryEventsRaw -notmatch '(?m)^oom 0\r?$' -or $streamedSourceProof.memoryEventsRaw -notmatch '(?m)^oom_kill 0\r?$'){throw 'Actual streamed-source pressure proof invalid'}
      $facts.streamedSourceAdmissionTests=1
      $facts.streamedSourceAdmissionProof=$streamedSourceProof

      $nativeCapacityOutput=((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_NATIVE_CAPACITY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_native::tests::aggregate_capacity_refuses_before_touching_late_shell_source --exact --ignored --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $nativeCapacityExit=$LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-native-capacity-tests.txt",$nativeCapacityOutput,$utf8)
      $nativeCapacityProofs=[regex]::Matches($nativeCapacityOutput,'native_capacity_observation=(\{[^\r\n]*\})')
      if($nativeCapacityExit -ne 0 -or $nativeCapacityOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $nativeCapacityProofs.Count -ne 1){throw 'Actual native capacity cold-source coverage incomplete'}
      $nativeCapacityProof=$nativeCapacityProofs[0].Groups[1].Value|ConvertFrom-Json
      if($nativeCapacityProof.status -ne 'PASS' -or $nativeCapacityProof.variant -ne 'product' -or $nativeCapacityProof.scope -ne 'actualPrivateNativeSnapshotAggregateRefusalOnly' -or $nativeCapacityProof.nativeMaximumBytes -ne 8388608 -or $nativeCapacityProof.shellLogicalBytes -ne 27262976 -or $nativeCapacityProof.lastSourceBytes -ne 1048576 -or $nativeCapacityProof.lastSourceSha256 -ne 'bf63d8a95fcc2e64619813aae35fdcbe871fdd9264caa3f365eb3aed0f679129' -or $nativeCapacityProof.lastSourceInitiallyResidentPages -ne 0 -or $nativeCapacityProof.lastSourceAfterRefusalResidentPages -ne 0 -or !$nativeCapacityProof.perSourceShellAccepted -or !$nativeCapacityProof.aggregateRejected -or !$nativeCapacityProof.handlesUnchanged -or !$nativeCapacityProof.observerOffsetUnchanged -or !$nativeCapacityProof.sourceMetadataUnchanged -or $nativeCapacityProof.sourceFilesystem -ne 'ext4' -or $nativeCapacityProof.physicalMemoryPeakMeasured -or $nativeCapacityProof.validTransactionPerformanceClaimed -or $nativeCapacityProof.originalOomOrAllocationAbortClaimed -or $nativeCapacityProof.canExecute -or $nativeCapacityProof.fullTransactionMemoryBudget){throw 'Actual native capacity cold-source proof invalid'}
      $facts.nativeRemainingCapacityTests=1
      $facts.nativeRemainingCapacityProof=$nativeCapacityProof

      $runtimeFreshPhysical=((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_PREPARATION_HEAP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_runtime::tests::fresh_runtime_source_pressure_refuses_cold_source_and_readmits --exact --ignored --nocapture --test-threads=1' 2>&1) -join [Environment]::NewLine).Trim()
      $runtimeFreshPhysicalExit=$LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-runtime-fresh-pressure-tests.txt",$runtimeFreshPhysical,$utf8)
      $runtimeFreshSourceProofs=[regex]::Matches($runtimeFreshPhysical,'sealed_source_admission_proof=(\{[^\r\n]*\})')
      if($runtimeFreshPhysicalExit -ne 0 -or $runtimeFreshPhysical -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $runtimeFreshSourceProofs.Count -ne 1){throw 'Actual fresh Runtime source pressure coverage incomplete'}
      $runtimeFreshSourceProof=$runtimeFreshSourceProofs[0].Groups[1].Value|ConvertFrom-Json
      if($runtimeFreshSourceProof.status -ne 'PASS' -or $runtimeFreshSourceProof.scope -ne 'actualRuntimeFreshSourceStreamAdmissionOnly' -or $runtimeFreshSourceProof.sourceBytes -ne 7340032 -or $runtimeFreshSourceProof.sourceSha256 -ne '77f09e16a0849ec879de2c36b19b80b9311203a9587458de713a57c9752f761f' -or $runtimeFreshSourceProof.requiredFutureBytes -ne 81797120 -or $runtimeFreshSourceProof.operatingFloorBytes -ne 67108864 -or $runtimeFreshSourceProof.qaParentMemoryMax -ne 268435456 -or $runtimeFreshSourceProof.pressureBytes -ne 201326592 -or $runtimeFreshSourceProof.refused.errno -ne 12 -or !$runtimeFreshSourceProof.refused.sourceUnreadOnRefusal -or !$runtimeFreshSourceProof.accepted.captured -or !$runtimeFreshSourceProof.temporaryGroupsRemoved -or !$runtimeFreshSourceProof.rootControllerRestored -or !$runtimeFreshSourceProof.pressureExitedAndReaped -or $runtimeFreshSourceProof.canExecute -or $runtimeFreshSourceProof.fullTransactionMemoryBudget){throw 'Actual fresh Runtime source pressure proof invalid'}
      $facts.runtimeFreshSourceTests=1
      $facts.runtimeFreshSourceProof=$runtimeFreshSourceProof



      $policyPreparationOutput = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::preparation_memory_tests::actual_policy_source_pressure_refuses_and_readmits --exact --ignored --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $policyPreparationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-preparation-admission-tests.txt", $policyPreparationOutput, $utf8)
      $policyPreparationProof = [regex]::Matches($policyPreparationOutput, 'policy_preparation_memory_proof=(\{[^\r\n]*\})')
      if ($policyPreparationExit -ne 0 -or $policyPreparationOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $policyPreparationProof.Count -ne 1) { throw 'Actual policy preparation memory admission incomplete.' }
      $policyPreparationProof = $policyPreparationProof[0].Groups[1].Value | ConvertFrom-Json
      if ($policyPreparationProof.status -ne 'PASS' -or $policyPreparationProof.scope -ne 'actualPolicyPreparationMemoryAdmissionOnly' -or $policyPreparationProof.databaseBytes -ne 33554432 -or $policyPreparationProof.qaParentMemoryMax -ne 268435456 -or $policyPreparationProof.qaParentSwapMax -ne 0 -or $policyPreparationProof.leafMemoryMax -ne 'max' -or $policyPreparationProof.pressureBytes -ne 134217728 -or $policyPreparationProof.requiredFutureBytes -ne 134217728 -or $policyPreparationProof.refused.captured -ne $false -or $policyPreparationProof.refused.errno -ne 12 -or $policyPreparationProof.accepted.captured -ne $true -or $policyPreparationProof.accepted.errno -ne $null -or !$policyPreparationProof.pressureExitedAndReaped -or !$policyPreparationProof.temporaryGroupsRemoved -or !$policyPreparationProof.rootControllerRestored -or $policyPreparationProof.productLimitsModified -or $policyPreparationProof.canExecute -or $policyPreparationProof.fullTransactionMemoryBudget) { throw 'Actual policy preparation pressure proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-preparation-admission-*" | wc -l').Trim() -ne '0') { throw 'Preparation admission fixture was not removed.' }
      $facts.policyPreparationAdmissionTests = 1
      $facts.policyPreparationAdmissionProof = $policyPreparationProof
      $backupPreparationOutput = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_BACKUP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_backup::preparation_memory_tests::actual_backup_source_pressure_refuses_and_readmits --exact --ignored --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $backupPreparationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-backup-preparation-admission-tests.txt", $backupPreparationOutput, $utf8)
      $backupPreparationProof = [regex]::Matches($backupPreparationOutput, 'backup_preparation_memory_proof=(\{[^\r\n]*\})')
      if ($backupPreparationExit -ne 0 -or $backupPreparationOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $backupPreparationProof.Count -ne 1) { throw 'Actual backup preparation memory admission incomplete.' }
      $backupPreparationProof = $backupPreparationProof[0].Groups[1].Value | ConvertFrom-Json
      if ($backupPreparationProof.status -ne 'PASS' -or $backupPreparationProof.scope -ne 'actualBackupPreparationMemoryAdmissionOnly' -or $backupPreparationProof.sourceBytes -ne 16777216 -or $backupPreparationProof.sourceSha256 -ne '55c7e25571a69216de25162f191bb2847201a09ee7efe46b5bada034acc695d5' -or $backupPreparationProof.qaParentMemoryMax -ne 268435456 -or $backupPreparationProof.qaParentSwapMax -ne 0 -or $backupPreparationProof.leafMemoryMax -ne 'max' -or $backupPreparationProof.pressureBytes -ne 201326592 -or $backupPreparationProof.requiredFutureBytes -ne 100663296 -or $backupPreparationProof.operatingFloorBytes -ne 67108864 -or $backupPreparationProof.refused.captured -ne $false -or $backupPreparationProof.refused.error -ne 'insufficientBackupPreparationMemory' -or !$backupPreparationProof.refused.coldSourceUnreadOnRefusal -or !$backupPreparationProof.refused.destinationAbsentOnRefusal -or !$backupPreparationProof.refused.existingPrivateRecoveryWithoutPreparationAdmission -or !$backupPreparationProof.refused.addressSpaceAllocationPossible -or !$backupPreparationProof.refused.sourceInitiallyCold -or !$backupPreparationProof.accepted.sourceInitiallyCold -or $backupPreparationProof.accepted.captured -ne $true -or $backupPreparationProof.accepted.error -ne $null -or !$backupPreparationProof.sourceBytesUnchanged -or !$backupPreparationProof.pressureExitedAndReaped -or !$backupPreparationProof.temporaryGroupsRemoved -or !$backupPreparationProof.rootControllerRestored -or !$backupPreparationProof.coreDisabled -or $backupPreparationProof.productLimitsModified -or $backupPreparationProof.canExecute -or $backupPreparationProof.fullTransactionMemoryBudget) { throw 'Actual backup preparation pressure proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "backup-test-*" | wc -l').Trim() -ne '0') { throw 'Backup preparation fixture was not removed.' }
      $facts.backupPreparationAdmissionTests = 1
      $facts.backupPreparationAdmissionProof = $backupPreparationProof
      $recordMemoryOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::short_database_records_prepare_without_per_line_heap_arrays --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $recordMemoryExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-record-memory-tests.txt", $recordMemoryOutput, $utf8)
      $recordMemoryProof = [regex]::Matches($recordMemoryOutput, 'policy_record_memory_proof=(\{[^\r\n]*\})')
      if ($recordMemoryExit -ne 0 -or $recordMemoryOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $recordMemoryProof.Count -ne 1) { throw 'Original worker database record memory test incomplete.' }
      $recordMemoryProof = $recordMemoryProof[0].Groups[1].Value | ConvertFrom-Json
      if ($recordMemoryProof.status -ne 'PASS' -or $recordMemoryProof.scope -ne 'originalWorkerPolicyRecordMetadataOnly' -or $recordMemoryProof.databaseBytes -ne 1048576 -or $recordMemoryProof.databaseSha256 -ne 'df4494cf72a844b4bf51076d671aec8c5134b6879b8938ae82cedfc3efe900d9' -or $recordMemoryProof.extraAddressSpace -ne 4194304 -or $recordMemoryProof.refusedArrayBytes -ne 8388608 -or !$recordMemoryProof.databaseAllocationPossible -or !$recordMemoryProof.referenceArrayAllocationRefused -or !$recordMemoryProof.originalWorkerPolicySnapshot -or $recordMemoryProof.installedHooks -ne 1 -or !$recordMemoryProof.processSurvived -or !$recordMemoryProof.handlesUnchanged -or !$recordMemoryProof.sourceMetadataUnchanged -or !$recordMemoryProof.coreDisabled -or $recordMemoryProof.canExecute -or $recordMemoryProof.fullTransactionMemoryBudget) { throw 'Original worker database record memory proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-record-memory-*" | wc -l').Trim() -ne '0') { throw 'Policy record memory fixture was not removed.' }
      $facts.policyRecordMemoryTests = 1
      $facts.policyRecordMemoryProof = $recordMemoryProof
      $inventoryProjectionOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::inventory_metadata_is_validated_without_retaining_unused_lists --exact --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $inventoryProjectionExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-inventory-projection-memory-tests.txt", $inventoryProjectionOutput, $utf8)
      $inventoryProjectionProof = [regex]::Matches($inventoryProjectionOutput, 'inventory_projection_memory_proof=(\{[^\r\n]*\})')
      if ($inventoryProjectionExit -ne 0 -or $inventoryProjectionOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $inventoryProjectionProof.Count -ne 1) { throw 'Original worker inventory projection memory test incomplete.' }
      $inventoryProjectionProof = $inventoryProjectionProof[0].Groups[1].Value | ConvertFrom-Json
      if ($inventoryProjectionProof.status -ne 'PASS' -or $inventoryProjectionProof.scope -ne 'originalWorkerPolicyValidatedInventoryIdentitiesOnly' -or $inventoryProjectionProof.databaseBytes -ne 1048576 -or $inventoryProjectionProof.databaseSha256 -ne '729095b2c4e6d2fa4b7fbe3b2a6f82337c619c840ede6f0429ab78fcd328aa49' -or $inventoryProjectionProof.packages -ne 257 -or $inventoryProjectionProof.relationsPerObserver -ne 512 -or $inventoryProjectionProof.extraAddressSpace -ne 4194304 -or !$inventoryProjectionProof.databaseAllocationPossible -or !$inventoryProjectionProof.eightMiBAllocationRefused -or !$inventoryProjectionProof.originalWorkerPolicySnapshot -or $inventoryProjectionProof.installedHooks -ne 1 -or !$inventoryProjectionProof.processSurvived -or !$inventoryProjectionProof.handlesUnchanged -or !$inventoryProjectionProof.sourceMetadataUnchanged -or !$inventoryProjectionProof.coreDisabled -or !$inventoryProjectionProof.metadataValidationRetained -or $inventoryProjectionProof.canExecute -or $inventoryProjectionProof.fullTransactionMemoryBudget) { throw 'Inventory identity projection proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-inventory-projection-*" | wc -l').Trim() -ne '0') { throw 'Inventory projection fixture was not removed.' }
      $facts.inventoryProjectionMemoryTests = 1
      $facts.inventoryProjectionMemoryProof = $inventoryProjectionProof
      $installedPathOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::deep_installed_paths_refuse_before_unbounded_parent_allocation --exact --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $installedPathExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-installed-path-budget-tests.txt", $installedPathOutput, $utf8)
      $installedPathProof = [regex]::Matches($installedPathOutput, 'installed_path_budget_proof=(\{[^\r\n]*\})')
      if ($installedPathExit -ne 0 -or $installedPathOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $installedPathProof.Count -ne 1) { throw 'Installed path count refusal test incomplete.' }
      $installedPathProof = $installedPathProof[0].Groups[1].Value | ConvertFrom-Json
      if ($installedPathProof.status -ne 'PASS' -or $installedPathProof.scope -ne 'originalWorkerPolicyInstalledPathCountRefusalOnly' -or $installedPathProof.databaseBytes -ne 392993 -or $installedPathProof.databaseSha256 -ne '9943ae10eb7012350a9234507a7e04b29c2525520500d3e54b3faa63842f10cd' -or $installedPathProof.directoriesInSource -ne 96 -or $installedPathProof.extraAddressSpace -ne 100663296 -or !$installedPathProof.oneTwentyEightMiBAllocationRefused -or $installedPathProof.error -ne 'tooManyInstalledPaths' -or !$installedPathProof.originalWorkerPolicySnapshot -or !$installedPathProof.processSurvived -or !$installedPathProof.handlesUnchanged -or !$installedPathProof.sourceMetadataUnchanged -or !$installedPathProof.sourceBytesUnchanged -or !$installedPathProof.coreDisabled -or $installedPathProof.canExecute -or $installedPathProof.fullTransactionMemoryBudget) { throw 'Installed path count refusal proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-installed-path-budget-*" | wc -l').Trim() -ne '0') { throw 'Installed path count fixture was not removed.' }
      $facts.installedPathBudgetTests = 1
      $facts.installedPathBudgetProof = $installedPathProof
      $pathConstructionOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::long_installed_paths_prepare_without_spare_capacity_or_merge_copies --exact --test-threads=1 --nocapture' 2>&1) -join [Environment]::NewLine).Trim()
      $pathConstructionExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-path-construction-memory-tests.txt", $pathConstructionOutput, $utf8)
      $pathConstructionProof = [regex]::Matches($pathConstructionOutput, 'path_construction_memory_proof=(\{[^\r\n]*\})')
      if ($pathConstructionExit -ne 0 -or $pathConstructionOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $pathConstructionProof.Count -ne 1) { throw 'Original worker owned path construction test incomplete.' }
      $pathConstructionProof = $pathConstructionProof[0].Groups[1].Value | ConvertFrom-Json
      if ($pathConstructionProof.status -ne 'PASS' -or $pathConstructionProof.scope -ne 'originalWorkerPolicyOwnedPathConstructionOnly' -or $pathConstructionProof.databaseBytes -ne 4227109 -or $pathConstructionProof.databaseSha256 -ne 'd02b807f0ff88acb37d9a11eb3be7f5f775528eed511e89beaaa88b1776b2dcd' -or $pathConstructionProof.files -ne 16369 -or $pathConstructionProof.directories -ne 15 -or $pathConstructionProof.pathBytes -ne 4095 -or $pathConstructionProof.extraAddressSpace -ne 100663296 -or !$pathConstructionProof.oneTwentyEightMiBAllocationRefused -or !$pathConstructionProof.originalWorkerPolicySnapshot -or $pathConstructionProof.installedHooks -ne 1 -or !$pathConstructionProof.processSurvived -or !$pathConstructionProof.handlesUnchanged -or !$pathConstructionProof.sourceMetadataUnchanged -or !$pathConstructionProof.sourceBytesUnchanged -or !$pathConstructionProof.coreDisabled -or $pathConstructionProof.canExecute -or $pathConstructionProof.fullTransactionMemoryBudget) { throw 'Owned path construction proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-path-construction-*" | wc -l').Trim() -ne '0') { throw 'Owned path construction fixture was not removed.' }
      $facts.pathConstructionMemoryTests = 1
      $facts.pathConstructionMemoryProof = $pathConstructionProof
      $borrowedOrderOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_installed_scope::borrowed_tests --test-threads=1' 2>&1) -join "`n").Trim()
      $borrowedOrderExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-borrowed-path-order-tests.txt", $borrowedOrderOutput, $utf8)
      if ($borrowedOrderExit -ne 0 -or $borrowedOrderOutput -notmatch 'test result: ok\. 2 passed; 0 failed; 0 ignored;') { throw 'Logical path byte order or init projection coverage incomplete.' }
      $facts.borrowedPathOrderTests = 2
      $borrowedPolicyOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::long_path_policy_and_pax_metadata_prepare_under_data_limit --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $borrowedPolicyExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-borrowed-policy-data-tests.txt", $borrowedPolicyOutput, $utf8)
      $borrowedPolicyProof = [regex]::Matches($borrowedPolicyOutput, 'borrowed_policy_data_proof=(\{[^\r\n]*\})')
      if ($borrowedPolicyExit -ne 0 -or $borrowedPolicyOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $borrowedPolicyProof.Count -ne 1) { throw 'Original worker borrowed path DATA proof missing.' }
      $borrowedPolicyProof = $borrowedPolicyProof[0].Groups[1].Value | ConvertFrom-Json
      if ($borrowedPolicyProof.status -ne 'PASS' -or $borrowedPolicyProof.scope -ne 'originalWorkerPolicyBorrowedPathDataLimitOnly' -or $borrowedPolicyProof.databaseBytes -ne 33554432 -or $borrowedPolicyProof.databaseSha256 -ne '1c46fb9ef4699e751fb993ec76e801d60e1e1cbbd4a651aa877a89e9987c9c81' -or $borrowedPolicyProof.archiveSha256 -ne '9cf800541f3f7a9c948d37599cdd247c9d1e0beba945b85884648bb8a6dbb60a' -or $borrowedPolicyProof.longPathFiles -ne 16369 -or $borrowedPolicyProof.pathBytes -ne 4095 -or $borrowedPolicyProof.paxCommentBytes -ne 20971520 -or $borrowedPolicyProof.extraDataBytes -ne 83886080 -or !$borrowedPolicyProof.largeAllocationRefused -or !$borrowedPolicyProof.addressSpaceLimitUnchanged -or !$borrowedPolicyProof.originalWorkerPolicySnapshot -or $borrowedPolicyProof.installedHooks -ne 1 -or !$borrowedPolicyProof.handlesUnchanged -or !$borrowedPolicyProof.sourceMetadataAndHashesUnchanged -or !$borrowedPolicyProof.coreDisabled -or $borrowedPolicyProof.fixtureExecuted -or $borrowedPolicyProof.physicalMemoryPeakMeasured -or $borrowedPolicyProof.canExecute -or $borrowedPolicyProof.fullTransactionMemoryBudget) { throw 'Borrowed policy DATA proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-borrowed-policy-data-*" | wc -l').Trim() -ne '0') { throw 'Borrowed policy fixture was not removed.' }
      $facts.borrowedPolicyDataTests = 1
      $facts.borrowedPolicyDataProof = $borrowedPolicyProof
      $workspaceOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_workspace_ --skip package_workspace_mount::output_memory::tests:: --nocapture --test-threads=1' 2>&1) -join "`n").Trim()
      $workspaceExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-workspace-tests.txt", $workspaceOutput, $utf8)
      if ($workspaceExit -ne 0 -or $workspaceOutput -notmatch 'test result: ok\. 19 passed; 0 failed; 0 ignored;' -or !$workspaceOutput.Contains('held_mount_id_statx_matches_fdinfo_for_files_directories_and_path_symlinks')) { throw "Workspace allocation coverage incomplete: $workspaceOutput" }
      $facts.packageWorkspaceTests = 19
      $facts.packageWorkspacePrepareTests = 3
      $null = Invoke-Guest 'umount /root/package-workspace-tests'
      $pairDevice = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-pair ] && [ "$(cat "$disk/size")" = 524288 ] && basename "$disk"; done; true'
      if ($pairDevice -notmatch '^vd[a-z]+$') { throw 'Paired workspace test disk identity ambiguous or missing.' }
      $null = Invoke-Guest "mkdir -m 700 /root/package-pair-tests && mount -t ext4 -o nosuid,nodev,noexec /dev/$pairDevice /root/package-pair-tests && chmod 700 /root/package-pair-tests"
      $pairOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_storage --skip actual_pair_allocation_failure_retention_and_plan_binding --test-threads=1' 2>&1) -join "`n").Trim()
      $pairExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-pair-budget-tests.txt", $pairOutput, $utf8)
      if ($pairExit -ne 0 -or $pairOutput -notmatch 'test result: ok\. 11 passed; 0 failed; 0 ignored;') { throw "Paired allocation/preparation coverage incomplete: $pairOutput" }
      $pairActual = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_BACKUP_TEST_ROOT=/root/package-pair-tests /tmp/package-backup-tests package_candidate_storage::tests::guest::actual_pair_allocation_failure_retention_and_plan_binding --exact --ignored --test-threads=1' 2>&1) -join "`n").Trim()
      $pairActualExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-pair-actual-tests.txt", $pairActual, $utf8)
      if ($pairActualExit -ne 0 -or $pairActual -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw "Actual paired preparation coverage incomplete: $pairActual" }
      $pairProof = Invoke-Guest 'cat /root/package-pair-proof.json'
      [IO.File]::WriteAllText("$evidence/package-pair-proof.json", $pairProof, $utf8)
      $facts.pairedWorkspacePreparation = $pairProof | ConvertFrom-Json
      if ($facts.pairedWorkspacePreparation.status -ne 'PASS' -or $facts.pairedWorkspacePreparation.scope -ne 'disposablePairedWorkspacePreparationOnly' -or $facts.pairedWorkspacePreparation.canExecute -ne $false -or $facts.pairedWorkspacePreparation.transactionFinalized -ne $false) { throw 'Paired workspace proof invalid.' }
      foreach ($field in @('combinedShortageBeforeAllocation','sharedVolumeSummedOnce','rootRetargetRefused','configurationLocksRetained','scopePoisoned','nativeLockRetained','coordinatorLockRetained','partialPairRetained','failedPairUnassigned','formatterRestored','samePlanAssigned','replayBeforeAllocation','preparedHistoryUnbound','packageStateUnchanged','journalCombinedShortageBeforeAllocation','journalImageOnlyStillFits','journalPreparedBytesUnmodified','journalOriginalLocksRetained')) {
        if ($facts.pairedWorkspacePreparation.checks.$field -ne $true) { throw "Paired workspace proof missing: $field" }
      }
      $facts.pairedWorkspaceBudgetTests = 11
      $facts.pairedWorkspaceActualTests = 1
      $null = Invoke-Guest 'sync; umount /root/package-pair-tests'
      $preparationDevice = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-preparation ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
      if ($preparationDevice -notmatch '^vd[a-z]+$') { throw 'Preparation test disk identity ambiguous or missing.' }
      $null = Invoke-Guest "mkdir -m 700 /root/package-mounted-preparation && mount -t ext4 -o nosuid,nodev,noexec /dev/$preparationDevice /root/package-mounted-preparation && chmod 700 /root/package-mounted-preparation"
      $preparationProbe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-preparation-probe'
      $facts.mountedPreparationProbeSha256 = (Get-FileHash -LiteralPath $preparationProbe -Algorithm SHA256).Hash.ToLowerInvariant()
      Send-GuestFile $preparationProbe '/root/package-preparation-probe'
      if ((Invoke-Guest 'sha256sum /root/package-preparation-probe | cut -d" " -f1') -ne $facts.mountedPreparationProbeSha256) { throw 'Preparation probe upload mismatch.' }
      $null = Invoke-Guest 'chmod 700 /root/package-preparation-probe'
      $facts.mountedPreparation = [ordered]@{}
      foreach ($mode in @('success', 'failure')) {
        $preparationOutput = ((& ssh @sshArguments "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-preparation-probe $mode /tmp/package-review/artifact-plan.json" 2>&1) -join "`n").Trim()
        $preparationExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/mounted-preparation-$mode.json", $preparationOutput, $utf8)
        if ($preparationExit -ne 0) { throw "Mounted preparation $mode failed: $preparationOutput" }
        $proof = $preparationOutput | ConvertFrom-Json
        if ($proof.status -ne 'PASS' -or $proof.scope -ne 'disposableMountedPreparationOnly' -or $proof.mode -ne $mode -or $proof.canExecute -ne $false -or $proof.transactionFinalized -ne $false) { throw 'Mounted preparation proof invalid.' }
        $required = @('privateNamespace','coveredRootsRestored','loopsDetached','nativeLockRetained','coordinatorLockRetained','preparedJournalVerified','packageStateUnchanged')
        if ($mode -eq 'success') { $required += @('samePlanImages','jointBaselineReadback','configurationLocksRetained','callbackFailureCleanup','secondMountFailureCleanup','namespaceReuseRefused','publicReportIgnored') }
        else { $required += @('scopePoisoned','assignedPairRetained','capacityErrorPreserved') }
        foreach ($field in $required) { if ($proof.checks.$field -ne $true) { throw "Mounted preparation proof missing $field" } }
        $facts.mountedPreparation[$mode] = $proof
      }
      # The SSH parent remains outside both worker namespaces; no child mount
      # may cover these roots, including after callback or second-mount refusal.
      $null = Invoke-Guest 'test -z "$(ls -A /root/package-mounted-preparation/success/recovery-root)" && test -z "$(ls -A /root/package-mounted-preparation/failure/recovery-root)" && test -z "$(ls -A /root/package-mounted-preparation/failure/candidate-root)" && test "$(cat /root/package-mounted-preparation/success/candidate-root/retained-obstruction)" = "do not delete" && sync && umount /root/package-mounted-preparation'
      $serviceTests = Invoke-Guest 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_candidate_service --test-threads=1'
      [IO.File]::WriteAllText("$evidence/package-service-unit-tests.txt", $serviceTests, $utf8)
      if ($serviceTests -notmatch 'test result: ok\. 15 passed; 0 failed; 0 ignored;') { throw 'Service configuration unit coverage incomplete.' }
      $facts.serviceConfigurationTests = 15
      # History and configured execution use independent journal roots. Exercise
      # history before the first owned run; its original post-reboot gate remains.
      if ($ValidateConfiguredLaunch) {
    $probe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-coordinator-probe'
    $facts.coordinatorProbeSha256 = (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
    Send-GuestFile $probe '/root/package-coordinator-probe-bin'
    if ((Invoke-Guest 'sha256sum /root/package-coordinator-probe-bin | cut -d" " -f1') -ne $facts.coordinatorProbeSha256) { throw 'Coordinator probe upload mismatch.' }
    $null = Invoke-Guest 'chmod 700 /root/package-coordinator-probe-bin'
        $listing='for group in /sys/fs/cgroup/elysium-packages/*; do if [ -d "$group" ]; then basename "$group"; fi; done; true'
        $emptyBefore=Invoke-Guest $listing
        [IO.File]::WriteAllText("$evidence/history-before-configured-groups.txt",$emptyBefore,$utf8)
        if($emptyBefore){throw 'History fixture precedes all configured owned groups'}
        $null=Invoke-Guest 'if [ ! -d /sys/fs/cgroup/elysium-packages ]; then mkdir -m 700 /sys/fs/cgroup/elysium-packages; fi'
        $facts.packageOperationHistoryBeforeReboot = Invoke-PackageOperationHistoryGate -Phase beforeReboot -EvidenceDirectory $evidence -ProjectRoot $projectRoot
        $emptyAfter=Invoke-Guest $listing
        if($emptyAfter){throw 'History fixture retained a workload group'}
        # Only its own empty, volatile QA parent is retired. The service fixture
        # requires a new parent; no owned run or persistent history is removed.
        $null=Invoke-Guest 'kill "$(cat /root/package-operation-history-fixture/server.pid)"; sleep 1; test -z "$(cat /sys/fs/cgroup/elysium-packages/cgroup.procs)"; test -z "$(find /sys/fs/cgroup/elysium-packages -mindepth 1 -maxdepth 1 -type d)"; rmdir /sys/fs/cgroup/elysium-packages'
        $facts.historyBeforeConfiguredLaunch=$true
      }
      $serviceDevice = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-service ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
      if ($serviceDevice -notmatch '^vd[a-z]+$') { throw 'Service test disk identity ambiguous or missing.' }
      $null = Invoke-Guest "mkdir -m 700 /root/package-service-tests && mount -t ext4 -o nosuid,nodev,noexec /dev/$serviceDevice /root/package-service-tests && chmod 700 /root/package-service-tests"
      $serviceProbe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-service-probe'
      $facts.serviceProbeSha256 = (Get-FileHash -LiteralPath $serviceProbe -Algorithm SHA256).Hash.ToLowerInvariant()
      Send-GuestFile $serviceProbe '/root/package-service-probe'
      if ((Invoke-Guest 'sha256sum /root/package-service-probe | cut -d" " -f1') -ne $facts.serviceProbeSha256) { throw 'Service probe upload mismatch.' }
      $null = Invoke-Guest 'chmod 700 /root/package-service-probe'
      if ($ValidateConfiguredUpgrade) {
        foreach ($item in @($catalogManifest.artifacts | Where-Object { $_.name -in @('rpcd','rpcd-mod-ucode') })) {
          $cached = Join-Path $projectRoot ".tmp/openwrt-dependencies/multi-uplink/packages/$($item.filename)"
          if ((Get-FileHash -LiteralPath $cached -Algorithm SHA256).Hash.ToLowerInvariant() -ne $item.sha256) { throw 'Frozen upgrade artifact differs.' }
          Send-GuestFile $cached "/root/package-artifact-cache/$($item.filename)"
        }
      }
      $serviceSeedMode = if ($ValidateConfiguredRuntimeInodeRefusal) { 'seed-runtime-inode-refusal' } elseif ($ValidateConfiguredUpgradeRefusal) { 'seed-upgrade-refusal' } elseif ($ValidateConfiguredUpgrade -and $ConfiguredFault -ne 'none') { "seed-upgrade-fault $ConfiguredFault" } elseif ($ValidateConfiguredUpgrade) { 'seed-upgrade' } elseif ($ConfiguredHookFault -ne 'none') { "seed-hook-fault $ConfiguredHookFault" } elseif ($ConfiguredFault -ne 'none') { "seed-fault $ConfiguredFault" } elseif ($ValidateConfiguredRuntimeRefusal) { 'seed-runtime-refusal' } elseif ($ValidateConfiguredLaunch) { 'seed-owned' } else { 'seed' }
      $facts.serviceConfiguredUpgradeRefusal = [bool]$ValidateConfiguredUpgradeRefusal
      $facts.serviceConfiguredUpgrade = [bool]$ValidateConfiguredUpgrade
      $facts.serviceConfiguredLaunch = [bool]$ValidateConfiguredLaunch
      $facts.serviceConfiguredRuntimeRefusal = [bool]$ValidateConfiguredRuntimeRefusal
      $facts.serviceConfiguredRuntimeInodeRefusal = [bool]$ValidateConfiguredRuntimeInodeRefusal
      $facts.serviceConfiguredFault = $ConfiguredFault
      $facts.serviceConfiguredHookFault = $ConfiguredHookFault
      $serviceSeed = ((& ssh @sshArguments "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe $serviceSeedMode /tmp/package-review/artifact-plan.json" 2>&1) -join "`n").Trim()
      $serviceExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/service-seed.json", $serviceSeed, $utf8)
      if ($ConfiguredFault -ne 'none') {
        foreach ($faultFile in @('fault-prepared.json','fault-injected.json','fault-completed.json','fault-child.stderr','fault-monitor.stderr')) {
          $null = & scp @scpArguments "root@127.0.0.1:/root/package-service-tests/$faultFile" "$evidence/$faultFile" 2>$null
        }
      }
      if ($ValidateConfiguredRuntimeInodeRefusal) {
        foreach ($file in @('runtime-inode-plan.json','runtime-inode-parent-output.json')) { $null = & scp @scpArguments "root@127.0.0.1:/root/package-service-tests/$file" "$evidence/$file" 2>$null }
      }
      if ($ConfiguredHookFault -ne 'none') {
        foreach ($hookFile in @('hook-plan.json','hook-observed.json','hook-diagnostics.json','hook-parent-output.json','memory-oom-observed.json','native-timeout-observed.json','output-limit-observed.json','trace-refusal-observed.json','sigsys-termination-observed.json','fault-monitor.stderr')) {
          $null = & scp @scpArguments "root@127.0.0.1:/root/package-service-tests/$hookFile" "$evidence/$hookFile" 2>$null
        }
      }
      if ($ValidateConfiguredUpgrade) {
        foreach ($file in @('upgrade-plan.json','upgrade-observed.json','upgrade-refusal-diagnostics.json','upgrade-trust-diagnostic.json','fault-monitor.stderr','script-memfd-expectations.json','script-memfd-observed.json','script-body-policy.json')) { $null = & scp @scpArguments "root@127.0.0.1:/root/package-service-tests/$file" "$evidence/$file" 2>$null }
      }
      if ($ConfiguredFault -ne 'none' -or $ConfiguredHookFault -ne 'none' -or $ValidateConfiguredUpgrade) {
        foreach ($file in @('native-apk-attempt.json','native-apk-observed.json','upgrade-parent-output.json','busybox-attempt.json','busybox-mutation-probes.json','busybox-observed.json','commit-hooks-observed.json','path-anchors-observed.json','selectors-observed.json','shell-entries-observed.json','script-fallback-observed.json','legacy-opkg-observed.json','extended-shell-entries-observed.json','function-directory-observed.json','init-aliases-observed.json','runtime-inodes-observed.json','runtime-data-observed.json','input-budget-observed.json','hook-supervisor.json')) { $null = & scp @scpArguments "root@127.0.0.1:/root/package-service-tests/$file" "$evidence/$file" 2>$null }
      }
      if ($serviceExit -ne 0) { throw "Configured service seed failed: $serviceSeed" }
      $facts.serviceSeed = $serviceSeed | ConvertFrom-Json
      if ($ConfiguredFault -ne 'none' -or $ConfiguredHookFault -ne 'none' -or ($ValidateConfiguredUpgrade -and !$ValidateConfiguredUpgradeRefusal)) {
        $nativeObserved = if ($ConfiguredFault -ne 'none') { $facts.serviceSeed.injection } elseif ($ConfiguredHookFault -ne 'none') { $facts.serviceSeed.execution.observed } else { $facts.serviceSeed.observed }
        if ($nativeObserved.sealedApkStartupClosure -ne $true -or $nativeObserved.nativeMutationRefusals -ne 24) { throw 'Actual APK sealed startup closure or readonly mutation refusals missing.' }
      }
      if ($ValidateConfiguredUpgrade -and $ConfiguredFault -eq 'none' -and !$ValidateConfiguredUpgradeRefusal) {
        $memfdObserved = Get-Content "$evidence/script-memfd-observed.json" -Raw | ConvertFrom-Json
        $memfdApk = Get-Content "$evidence/native-apk-observed.json" -Raw | ConvertFrom-Json
        if ($memfdApk.status -ne 'PASS' -or $memfdApk.planSha256 -ne $facts.serviceSeed.planSha256 -or $memfdObserved.status -ne 'PASS' -or $memfdObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $memfdObserved.apkPid -ne $memfdApk.pid -or $memfdObserved.runId -ne $facts.serviceSeed.observed.runId -or $memfdObserved.observerOnly -ne $false -or $memfdObserved.independentPolicyMatched -ne $true -or $memfdObserved.registersUnchanged -ne $true -or $memfdObserved.canExecute -ne $false -or @($memfdObserved.scripts).Count -lt 1) { throw 'Actual APK script enforcement proof missing.' }
        foreach ($script in $memfdObserved.scripts) {
          if ($script.seals -ne 63 -or $script.sha256 -ne $script.expected.sha256 -or $script.bytes -ne $script.expected.bytes -or $script.device -ne $script.parentDevice -or $script.inode -ne $script.parentInode -or $script.execEventBeforeUserspace -ne $true -or $script.originalWorkerPolicyChecked -ne $true) { throw 'APK product body/seal/fd enforcement incomplete.' }
        }
        if (@($memfdObserved.scripts | Where-Object { $_.expected.package -eq 'rpcd' -and $_.expected.hook -eq 'post-upgrade' -and $_.expected.origin -eq 'authenticatedTarget' }).Count -ne 1) { throw 'Authenticated rpcd post-upgrade body not observed.' }
        $facts.scriptMemfdObserved = $memfdObserved
      }
      if ($ConfiguredHookFault -ne 'none') {
        $busyboxObserved = Get-Content "$evidence/busybox-observed.json" -Raw | ConvertFrom-Json
        if ($busyboxObserved.status -ne 'PASS' -or $busyboxObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $busyboxObserved.mutationRefusals -ne 12 -or $busyboxObserved.originalApkChild -ne $true -or @($busyboxObserved.bindings).Count -ne 3) { throw 'Actual APK hook did not prove readonly BusyBox and dependency consumption.' }
        $facts.busyboxObserved = $busyboxObserved
        $hooksObserved = Get-Content "$evidence/commit-hooks-observed.json" -Raw | ConvertFrom-Json
        if ($hooksObserved.status -ne 'PASS' -or $hooksObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $hooksObserved.heldScriptMatchesSnapshot -ne $true -or $hooksObserved.mutationRefusals -ne 10 -or @($hooksObserved.directories).Count -ne 2) { throw 'Actual APK global hook snapshot proof missing.' }
        $facts.commitHooksObserved = $hooksObserved
        $anchorsObserved = Get-Content "$evidence/path-anchors-observed.json" -Raw | ConvertFrom-Json
        if ($anchorsObserved.status -ne 'PASS' -or $anchorsObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $anchorsObserved.mutationRefusals -ne 22 -or @($anchorsObserved.directories).Count -ne 11) { throw 'Actual candidate ancestor mount proof missing.' }
        $facts.pathAnchorsObserved = $anchorsObserved
        $selectorsObserved = Get-Content "$evidence/selectors-observed.json" -Raw | ConvertFrom-Json
        if ($selectorsObserved.status -ne 'PASS' -or $selectorsObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $selectorsObserved.pid -ne $busyboxObserved.pid -or $selectorsObserved.runId -ne $busyboxObserved.runId -or $selectorsObserved.mutationRefusals -ne 4 -or @($selectorsObserved.links).Count -ne 2) { throw 'Actual interpreter selector mount proof missing.' }
        $facts.selectorsObserved = $selectorsObserved
        $shellObserved = Get-Content "$evidence/shell-entries-observed.json" -Raw | ConvertFrom-Json
        if ($shellObserved.status -ne 'PASS' -or $shellObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $shellObserved.pid -ne $busyboxObserved.pid -or $shellObserved.runId -ne $busyboxObserved.runId -or $shellObserved.functionsInvoked -ne $true -or $shellObserved.serviceUciJshnInvoked -ne $true -or $shellObserved.procdOpenedOnly -ne $true -or $shellObserved.mutationRefusals -ne 24 -or @($shellObserved.entries).Count -ne 6) { throw 'Actual shell entry snapshot consumption proof missing.' }
        $facts.shellEntriesObserved = $shellObserved
        $fallbackObserved = Get-Content "$evidence/script-fallback-observed.json" -Raw | ConvertFrom-Json
        if ($fallbackObserved.status -ne 'PASS' -or $fallbackObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $fallbackObserved.pid -ne $busyboxObserved.pid -or $fallbackObserved.runId -ne $busyboxObserved.runId -or $fallbackObserved.mutationRefusals -ne 4 -or $fallbackObserved.empty -ne $true -or $fallbackObserved.readonly -ne $true -or $fallbackObserved.noexec -ne $true) { throw 'Actual APK disk fallback block proof missing.' }
        $facts.scriptFallbackObserved = $fallbackObserved
        $legacyObserved = Get-Content "$evidence/legacy-opkg-observed.json" -Raw | ConvertFrom-Json
        if ($legacyObserved.status -ne 'PASS' -or $legacyObserved.planSha256 -ne $facts.serviceSeed.planSha256 -or $legacyObserved.pid -ne $busyboxObserved.pid -or $legacyObserved.runId -ne $busyboxObserved.runId -or $legacyObserved.destination -ne '/usr/lib/opkg' -or $legacyObserved.snapshot -ne '/candidate-apk-tools/legacy-opkg' -or $legacyObserved.mutationRefusals -ne 4 -or $legacyObserved.empty -ne $true -or $legacyObserved.readonly -ne $true -or $legacyObserved.noexec -ne $true) { throw 'Actual legacy OPKG include block proof missing.' }
        $facts.legacyOpkgObserved = $legacyObserved
        $extendedShell = Get-Content "$evidence/extended-shell-entries-observed.json" -Raw | ConvertFrom-Json
        if ($extendedShell.status -ne 'PASS' -or $extendedShell.planSha256 -ne $facts.serviceSeed.planSha256 -or $extendedShell.pid -ne $busyboxObserved.pid -or $extendedShell.runId -ne $busyboxObserved.runId -or $extendedShell.sourcedFiles -ne 8 -or $extendedShell.functionDefinitionsChecked -ne 8 -or $extendedShell.ipv4PreinitJsonInvoked -ne $true -or $extendedShell.retainedScriptDescriptors -ne $false -or $extendedShell.mutationRefusals -ne 32 -or @($extendedShell.entries).Count -ne 8) { throw 'Actual additional shell include consumption missing.' }
        $facts.extendedShellEntriesObserved = $extendedShell
        $functionDirectory = Get-Content "$evidence/function-directory-observed.json" -Raw | ConvertFrom-Json
        if ($functionDirectory.status -ne 'PASS' -or $functionDirectory.planSha256 -ne $facts.serviceSeed.planSha256 -or $functionDirectory.pid -ne $busyboxObserved.pid -or $functionDirectory.runId -ne $busyboxObserved.runId -or @($functionDirectory.directories).Count -ne 2 -or @($functionDirectory.files).Count -ne 11 -or $functionDirectory.rootGlobFiles -ne 10 -or $functionDirectory.fsckIncludeInvoked -ne $true -or $functionDirectory.fsckFunctionInvoked -ne $false -or $functionDirectory.rootProcdSourced -ne $false -or $functionDirectory.mutationRefusals -ne 12) { throw 'Actual function directory view proof missing.' }
        $facts.functionDirectoryObserved = $functionDirectory
        $initAliases = Get-Content "$evidence/init-aliases-observed.json" -Raw | ConvertFrom-Json
        if ($initAliases.status -ne 'PASS' -or $initAliases.mutationRefusals -ne 24 -or $initAliases.files.Count -ne 3) { throw 'Readonly init aliases observer incomplete.' }
        $facts.initAliasesObserved = $initAliases
        $runtimeInodes = Get-Content "$evidence/runtime-inodes-observed.json" -Raw | ConvertFrom-Json
        if ($runtimeInodes.status -ne 'PASS' -or $runtimeInodes.scope -ne 'independentRuntimeTmpfsInodesOnly' -or $runtimeInodes.pid -ne $busyboxObserved.pid -or $runtimeInodes.planSha256 -ne $busyboxObserved.planSha256 -or $runtimeInodes.runId -ne $busyboxObserved.runId -or $runtimeInodes.capacity -ne 64 -or $runtimeInodes.used -ne 53 -or $runtimeInodes.free -ne 11 -or $runtimeInodes.canExecute -ne $false) { throw 'Actual runtime tmpfs inode budget observation incomplete.' }
        $facts.runtimeInodesObserved = $runtimeInodes
        $runtimeData = Get-Content "$evidence/runtime-data-observed.json" -Raw | ConvertFrom-Json
        if ($runtimeData.status -ne 'PASS' -or $runtimeData.scope -ne 'independentRuntimeCopyDataPagesOnly' -or $runtimeData.pid -ne $busyboxObserved.pid -or $runtimeData.planSha256 -ne $busyboxObserved.planSha256 -or $runtimeData.runId -ne $busyboxObserved.runId -or $runtimeData.capacityBytes -ne 17825792 -or $runtimeData.canExecute -ne $false -or $runtimeData.physicalReservation -ne $false -or $runtimeData.includesDirectoryAndKernelMetadata -ne $false) { throw 'Actual runtime copy data budget observation incomplete.' }
        $dataPlan = $runtimeData.planned
        if ($dataPlan.scope -ne 'preparedPrivateRuntimeDataPagesOnly' -or $dataPlan.capacity -ne 17825792 -or $dataPlan.pageBytes -ne 4096 -or $dataPlan.regularFiles -ne $runtimeData.files.Count -or $dataPlan.symlinks -ne $runtimeData.links.Count -or $dataPlan.requiredDataBytes -gt $dataPlan.capacity -or $dataPlan.requiredDataBytes -ne $dataPlan.allocatedFileBytes + $dataPlan.conservativeSymlinkBytes -or $runtimeData.usedDataBytes -lt $dataPlan.allocatedFileBytes -or $runtimeData.usedDataBytes -gt $dataPlan.requiredDataBytes) { throw 'Runtime data plan does not match independently measured copies.' }
        $facts.runtimeDataObserved = $runtimeData
        $inputBudget = Get-Content "$evidence/input-budget-observed.json" -Raw | ConvertFrom-Json
        if ($inputBudget.status -ne 'PASS' -or $inputBudget.scope -ne 'independentInputCopiesDataPagesAndObjectsOnly' -or $inputBudget.pid -ne $busyboxObserved.pid -or $inputBudget.planSha256 -ne $busyboxObserved.planSha256 -or $inputBudget.runId -ne $busyboxObserved.runId -or $inputBudget.configurationSha256 -ne $runtimeData.configurationSha256 -or $inputBudget.capacityBytes -ne 34603008 -or $inputBudget.inodeCapacity -ne 512 -or $inputBudget.readonly -ne $true -or $inputBudget.noexec -ne $true -or $inputBudget.canExecute -ne $false -or $inputBudget.physicalReservation -ne $false -or $inputBudget.includesDirectoryAndKernelMetadata -ne $false) { throw 'Actual private input copy observation incomplete.' }
        $inputPlan = $inputBudget.planned
        if ($inputPlan.scope -ne 'preparedPrivateInputDataPagesAndObjectsOnly' -or $inputPlan.capacity -ne 34603008 -or $inputPlan.logicalCapacity -ne 33554432 -or $inputPlan.pageBytes -ne 4096 -or $inputPlan.regularFiles -ne $inputBudget.files.Count -or $inputPlan.directories -ne $inputBudget.directories.Count -or $inputPlan.requiredInodes -ne 1 + $inputBudget.files.Count + $inputBudget.directories.Count -or $inputPlan.requiredInodes -ne $inputBudget.usedInodes -or $inputPlan.requiredDataBytes -ne $inputBudget.usedDataBytes -or $inputPlan.requiredDataBytes -gt $inputPlan.capacity) { throw 'Private input plan differs from actual copies or tmpfs usage.' }
        $facts.inputBudgetObserved = $inputBudget

      }
      $serviceSeedScope = if ($ValidateConfiguredRuntimeInodeRefusal) { 'configuredOwnedRuntimeInodeRefusalOnly' } elseif ($ValidateConfiguredUpgradeRefusal) { 'configuredOwnedUpgradeRefusalOnly' } elseif ($ValidateConfiguredUpgrade -and $ConfiguredFault -ne 'none') { 'configuredOwnedUpgradeInterruptionOnly' } elseif ($ValidateConfiguredUpgrade) { 'configuredOwnedProductUpgradeOnly' } elseif ($ConfiguredHookFault -ne 'none') { 'configuredOwnedHookFailureOnly' } elseif ($ConfiguredFault -ne 'none') { 'configuredOwnedInterruptionOnly' } elseif ($ValidateConfiguredRuntimeRefusal) { 'configuredProductRuntimeRefusalOnly' } elseif ($ValidateConfiguredLaunch) { 'configuredOwnedProductInstallationOnly' } else { 'configuredServicePreparationAndInterruptionOnly' }
      if ($facts.serviceSeed.status -ne 'PASS' -or $facts.serviceSeed.scope -ne $serviceSeedScope -or $facts.serviceSeed.canExecute -ne $false -or $facts.serviceSeed.transactionFinalized -ne $false) { throw 'Invalid configured seed proof.' }
      $serviceSeedChecks = if ($ValidateConfiguredRuntimeInodeRefusal) { @('originalLocksHeld','sealedProductSupervisor','budgetRefusedBeforePublication','workerFailurePreserved','ownedKernelQuiescence','openDoesNotReconcile','earlyRecoveryRefused','sameKernelOwnedReconciliation','recoveryRequiredRetained','failedCandidateReadonly','fullCandidateBaselineUnchanged','nativeApkStateUnchanged','hookBodiesRetained','hookNotExecuted','candidateReportsAbsent','bothCoveredRootsRestored','loopsDetached','nativeLockReleasedAfterCleanup','packageStateUnchanged','sourceHooksRestored') } elseif ($ConfiguredHookFault -ne 'none') { @('baselineBoundHook','actualProductPid1','originalSealedEntries','originalLocksHeld',$(if ($ConfiguredHookFault -in @('outputLimit','traceOutput','sigsys')) { 'boundedCaptureRejected' } elseif ($ConfiguredHookFault -in @('memoryOom','nativeTimeout')) { 'nonzeroPayloadRejected' } else { 'zeroExitRejected' }),'workerFailurePreserved','boundedDiagnosticsOutsideCandidate','candidateReportsAbsent','ownedKernelQuiescence','openDoesNotReconcile','earlyRecoveryRefused','sameKernelOwnedReconciliation','recoveryRequiredRetained','failedCandidateReadonly','bothCoveredRootsRestored','loopsDetached','nativeLockReleasedAfterCleanup','packageStateUnchanged','sourceHookRestored') } elseif ($ConfiguredFault -ne 'none') { @('actualApkInterrupted','originalSealedEntries','originalLocksHeldBeforeDeath','pidfdDeathConfirmed','openDoesNotReconcile','sameKernelOwnedReconciliation','originalKernelQuiescence','originalWorkloadRetained','recoveryRequiredRetained','bothCoveredRootsRestored','loopsDetached','nativeLockReleasedAfterCleanup','packageStateUnchanged') } elseif ($ValidateConfiguredRuntimeRefusal) { @('configurationLockRetained','externalJournalLockRetained','nativeLockRetained','sameConfiguredPreparation','runtimeRefusedBeforeApplying','preparationPoisoned','preparedRetainedOnReopen','loopsDetached','bothCoveredRootsRestored','packageStateUnchanged') } else { @('configurationLockRetained','externalJournalLockRetained','nativeLockRetained','sameConfiguredPreparation','originalApplyingScope','openDoesNotReconcile','earlyRecoveryRefused','loopsDetached','packageStateUnchanged') }
      foreach ($field in $serviceSeedChecks) { if ($facts.serviceSeed.checks.$field -ne $true) { throw "Configured seed proof missing $field" } }
      if ($ValidateConfiguredRuntimeInodeRefusal) {
        $refused = $facts.serviceSeed
        $execution = $refused.execution
        if ($refused.record.state -ne 'recoveryRequired' -or $execution.parent.kernelQuiescent -ne $true -or $execution.supervisor.workerSuccess -ne $false -or $execution.supervisor.workerExitCode -ne 2 -or $execution.supervisor.workerStdout -ne '' -or $execution.supervisor.workerStderr -notmatch 'candidate runtime inode budget exceeded' -or $execution.publicationAbsent -ne $true) { throw 'Configured runtime inode budget was not refused before publication.' }
        if ($execution.parent.launch.runtimeSha256 -ne $binaryHash -or $execution.parent.launch.planSha256 -ne $refused.planSha256 -or $execution.fixture.sourceHooks -ne 13 -or $execution.fixture.baseAndMwan3Aliases -ne 52 -or $execution.fixture.expectedRuntimeInodes -ne 65 -or $execution.fixture.capacity -ne 64) { throw 'Runtime inode refusal differs from original product/plan or fixed fixture.' }
        if ($refused.candidate.readonly -ne $true -or $refused.candidate.baselineUnchanged -ne $true -or $refused.candidate.observation.manifestSha256 -ne $refused.record.backup.manifestSha256 -or $refused.candidate.observation.planSha256 -ne $refused.planSha256 -or $refused.candidate.nativeSha256 -ne $refused.nativeSha256 -or $refused.candidate.sourceHooks -ne 13 -or $refused.candidate.hookMarkersAbsent -ne $true) { throw 'Runtime budget refusal changed the original candidate baseline.' }
        $parentOutput = Get-Content "$evidence/runtime-inode-parent-output.json" -Raw | ConvertFrom-Json
        if ($parentOutput.code -ne 2 -or $parentOutput.parent.kernelQuiescent -ne $true -or $parentOutput.parent.launch.runtimeSha256 -ne $binaryHash -or $parentOutput.parent.workload.runId -ne $refused.record.workload.runId) { throw 'Runtime inode refusal raw parent evidence missing.' }
        $facts.runtimeInodeParentOutput = $parentOutput
      } elseif ($ValidateConfiguredUpgradeRefusal) {
        $refused = $facts.serviceSeed
        foreach ($field in @('solverMismatchBeforeNativeWrite','candidateApkUnchanged','nativeFailurePreserved','sameKernelOwnedReconciliation')) { if ($refused.checks.$field -ne $true) { throw "Upgrade refusal missing $field" } }
        if ($refused.record.state -ne 'recoveryRequired' -or $refused.supervisor.workerSuccess -ne $false -or $refused.supervisor.workerExitCode -ne 2) { throw 'Upgrade mismatch did not fail closed.' }
      } elseif ($ConfiguredHookFault -ne 'none') {
        $hook = $facts.serviceSeed
        if ($hook.mode -ne "hook-$ConfiguredHookFault" -or $hook.record.state -ne 'recoveryRequired' -or ($ConfiguredHookFault -notin @('memoryOom','nativeTimeout','outputLimit','traceOutput','sigsys') -and $hook.execution.payloadExitCode -ne 0) -or $hook.execution.workerExitCode -ne 2 -or $hook.execution.supervisor.workerSuccess -ne $false -or $hook.execution.parent.kernelQuiescent -ne $true -or $hook.candidate.readonly -ne $true -or ($ConfiguredHookFault -notin @('memoryOom','nativeTimeout','outputLimit','traceOutput','sigsys') -and $hook.candidate.assessment.installedChanges -ne 23)) { throw 'Configured native hook failure was not rejected after actual product execution.' }
        foreach ($field in @('actualApkWriteCommand','fixedPayloadPid1','originalSealedEntries','originalLocksHeld')) { if ($hook.execution.observed.$field -ne $true) { throw "Hook process observation missing $field" } }
        if ($hook.execution.observed.runtimeSha256 -ne $binaryHash -or $hook.execution.observed.planSha256 -ne $hook.planSha256) { throw 'Hook observation differs from original product/plan.' }
        if ($ConfiguredHookFault -eq 'memoryOom') {
          $memory = Get-Content "$evidence/memory-oom-observed.json" -Raw | ConvertFrom-Json
          $failedExit = ($null -ne $hook.execution.payloadOutcome.code -and $hook.execution.payloadOutcome.code -ne 0) -or $hook.execution.payloadOutcome.signal -eq 9
          if ($hook.execution.payloadOutcome.kind -ne 'exit' -or !$failedExit -or $hook.checks.kernelMemoryOomObserved -ne $true -or $hook.candidate.assessment -ne $null) { throw 'Memory OOM was not rejected as an interrupted native operation.' }
          if ($memory.status -ne 'PASS' -or $memory.scope -ne 'originalStoppedPayloadMemoryEventsOnly' -or $memory.planSha256 -ne $hook.planSha256 -or $memory.workload.runId -ne $hook.record.workload.runId -or $memory.rootDevice -ne $hook.record.workload.cgroupDevice -or $memory.rootInode -ne $hook.record.workload.cgroupInode -or $memory.memoryMax -ne '268435456' -or $memory.runMemoryMax -ne '536870912' -or $memory.swapMax -ne '0' -or $memory.oomGroup -ne '1' -or $memory.guestMemTotalKiB -lt 1048576 -or $memory.memoryEvents.oom -lt 1 -or $memory.memoryEvents.oom_kill -lt 1 -or $memory.cgroupEvents.populated -ne 0 -or $memory.limitsModified -ne $false -or $memory.signalInjected -ne $false -or $memory.canExecute -ne $false) { throw 'Original stopped payload kernel OOM evidence missing.' }
          if ($hook.execution.memoryOom.memoryEventsRaw -ne $memory.memoryEventsRaw -or $hook.candidate.tree.planSha256 -ne $hook.planSha256 -or $hook.candidate.sourceHookSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Memory OOM raw counters or failed tree observation differ.' }
          $facts.memoryOomObserved = $memory
        }
        if ($ConfiguredHookFault -eq 'nativeTimeout') {
          $timed = Get-Content "$evidence/native-timeout-observed.json" -Raw | ConvertFrom-Json
          if ($hook.execution.payloadOutcome.kind -ne 'exit' -or $hook.execution.payloadExitCode -ne 2 -or $hook.execution.payloadOutcome.signal -ne $null -or $hook.checks.nativeDeadlineObserved -ne $true -or $hook.candidate.assessment -ne $null) { throw 'Native deadline was not rejected as an interrupted native operation.' }
          if ($timed.status -ne 'PASS' -or $timed.scope -ne 'originalStoppedPayloadNativeDeadlineOnly' -or $timed.planSha256 -ne $hook.planSha256 -or $timed.workload.runId -ne $hook.record.workload.runId -or $timed.rootDevice -ne $hook.record.workload.cgroupDevice -or $timed.rootInode -ne $hook.record.workload.cgroupInode -or $timed.configurationSha256 -ne $hook.execution.configurationSha256 -or $timed.elapsedMillis -lt 30000 -or $timed.nativeDeadlineSeconds -ne 30 -or $timed.outerDeadlineSeconds -ne 90) { throw 'Original native deadline binding or elapsed time missing.' }
          if ($timed.nativeTimeoutDiagnostic -ne $true -or $timed.markerOccurrences -ne 1 -or $timed.memoryMax -ne '268435456' -or $timed.runMemoryMax -ne '536870912' -or $timed.swapMax -ne '0' -or $timed.oomGroup -ne '1' -or $timed.memoryEvents.oom -ne 0 -or $timed.memoryEvents.oom_kill -ne 0 -or $timed.runMemoryEvents.oom -ne 0 -or $timed.runMemoryEvents.oom_kill -ne 0 -or $timed.cgroupEvents.populated -ne 0 -or $timed.limitsModified -ne $false -or $timed.testSignalInjected -ne $false -or $timed.canExecute -ne $false) { throw 'Native timeout was confused with an injected signal, OOM or changed limit.' }
          if ($hook.execution.nativeTimeout.elapsedMillis -ne $timed.elapsedMillis -or $hook.candidate.tree.planSha256 -ne $hook.planSha256 -or $hook.candidate.sourceHookSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Native timeout sidecar differs from original execution.' }
          $facts.nativeTimeoutObserved = $timed
        }
        if ($ConfiguredHookFault -eq 'outputLimit') {
          $bounded = Get-Content "$evidence/output-limit-observed.json" -Raw | ConvertFrom-Json
          if ($hook.execution.payloadOutcome.kind -ne 'outputLimit' -or $hook.execution.payloadExitCode -ne $null -or $hook.checks.outerOutputLimitObserved -ne $true -or $hook.candidate.assessment -ne $null) { throw 'Outer output limit did not reject the interrupted operation.' }
          if ($bounded.status -ne 'PASS' -or $bounded.scope -ne 'originalStoppedPayloadOuterOutputLimitOnly' -or $bounded.planSha256 -ne $hook.planSha256 -or $bounded.workload.runId -ne $hook.record.workload.runId -or $bounded.rootDevice -ne $hook.record.workload.cgroupDevice -or $bounded.rootInode -ne $hook.record.workload.cgroupInode -or $bounded.configurationSha256 -ne $hook.execution.configurationSha256) { throw 'Outer output evidence differs from the original workload.' }
          if ($bounded.outerCaptureFailure -ne 'outputLimit' -or $bounded.nativeCaptureFailure -ne $null -or $bounded.nativeOutputLimitDiagnostic -ne $false -or $bounded.nativeTimeoutDiagnostic -ne $false -or $bounded.markerOccurrences -ne 1 -or $bounded.streamBytes -ne 131072 -or $bounded.stdoutBytes -ne 131072 -or $bounded.stderrBytes -gt 131072 -or $bounded.nativeDeadlineSeconds -ne 30 -or $bounded.outerDeadlineSeconds -ne 90) { throw 'Outer output cap or original deadlines changed.' }
          if ($bounded.memoryMax -ne '268435456' -or $bounded.runMemoryMax -ne '536870912' -or $bounded.swapMax -ne '0' -or $bounded.oomGroup -ne '1' -or $bounded.memoryEvents.oom -ne 0 -or $bounded.memoryEvents.oom_kill -ne 0 -or $bounded.runMemoryEvents.oom -ne 0 -or $bounded.runMemoryEvents.oom_kill -ne 0 -or $bounded.cgroupEvents.populated -ne 0 -or $bounded.limitsModified -ne $false -or $bounded.testSignalInjected -ne $false -or $bounded.canExecute -ne $false) { throw 'Outer output refusal was confused with OOM, changed limits or test signals.' }
          if ($hook.execution.outputLimit.stdoutSha256 -ne $bounded.stdoutSha256 -or $hook.execution.outputLimit.stderrSha256 -ne $bounded.stderrSha256 -or $hook.candidate.tree.planSha256 -ne $hook.planSha256) { throw 'Outer output sidecar differs from original streams or failed tree.' }
          $facts.outerOutputLimitObserved = $bounded
        }
        if ($ConfiguredHookFault -eq 'traceOutput') {
          $traced = Get-Content "$evidence/trace-refusal-observed.json" -Raw | ConvertFrom-Json
          if ($hook.execution.payloadOutcome.kind -ne 'io' -or $null -ne $hook.execution.payloadOutcome.errno -or $null -ne $hook.execution.payloadExitCode -or $hook.checks.traceRefusalObserved -ne $true -or $null -ne $hook.candidate.assessment) { throw 'Trace refusal did not retain an interrupted capture.' }
          if ($traced.status -ne 'PASS' -or $traced.scope -ne 'originalStoppedPayloadTraceRefusalOnly' -or $traced.outerCaptureFailure -ne 'io' -or $traced.planSha256 -ne $hook.planSha256 -or $traced.workload.runId -ne $hook.record.workload.runId -or $traced.rootDevice -ne $hook.record.workload.cgroupDevice -or $traced.rootInode -ne $hook.record.workload.cgroupInode -or $traced.configurationSha256 -ne $hook.execution.configurationSha256) { throw 'Trace refusal lost original workload/configuration binding.' }
          if (!$traced.refusalContext -or $traced.refusalContext.Length -gt 1024 -or $traced.workerStderr -ne $hook.execution.supervisor.workerStderr -or $traced.markerOccurrences -ne 1 -or $traced.stdoutBytes -gt 131072 -or $traced.stderrBytes -gt 131072 -or $traced.streamBytes -ne 131072 -or $traced.nativeDeadlineSeconds -ne 30 -or $traced.outerDeadlineSeconds -ne 90) { throw 'Trace refusal lacks bounded original worker context or streams.' }
          if ($traced.memoryMax -ne '268435456' -or $traced.runMemoryMax -ne '536870912' -or $traced.swapMax -ne '0' -or $traced.oomGroup -ne '1' -or $traced.memoryEvents.oom -ne 0 -or $traced.memoryEvents.oom_kill -ne 0 -or $traced.runMemoryEvents.oom -ne 0 -or $traced.runMemoryEvents.oom_kill -ne 0 -or $traced.cgroupEvents.populated -ne 0 -or $traced.limitsModified -ne $false -or $traced.testSignalInjected -ne $false -or $traced.canExecute -ne $false) { throw 'Trace refusal was confused with OOM, modified limits or test signals.' }
          if ($traced.stdoutSha256 -ne $hook.execution.traceRefusal.stdoutSha256 -or $traced.stderrSha256 -ne $hook.execution.traceRefusal.stderrSha256 -or $hook.candidate.tree.planSha256 -ne $hook.planSha256) { throw 'Trace refusal sidecar differs from original streams or failed tree.' }
          if ($traced.persistedTrace.code -ne 1 -or $traced.persistedTrace.reason -ne 'trace event limit exceeded' -or $traced.persistedTrace.pid -le 1 -or $traced.persistedTrace.stop -ne 3455 -or $traced.persistedTrace.events -ne 4097 -or $traced.persistedTrace.tasks -lt 1 -or $traced.persistedTrace.tasks -gt 64) { throw 'Actual trace cause was not persisted as bounded typed data.' }
          $facts.traceRefusalObserved = $traced
        }
        if ($ConfiguredHookFault -eq 'sigsys') {
          $stopped = Get-Content "$evidence/sigsys-termination-observed.json" -Raw | ConvertFrom-Json
          $terminal = $stopped.persistedSigsys
          if ($hook.execution.payloadOutcome.kind -ne 'io' -or $null -ne $hook.execution.payloadOutcome.errno -or $null -ne $hook.execution.payloadExitCode -or $hook.checks.sigsysTerminationObserved -ne $true -or $null -ne $hook.candidate.assessment) { throw 'SIGSYS did not retain the original interrupted capture.' }
          if ($stopped.status -ne 'PASS' -or $stopped.scope -ne 'originalStoppedPayloadSigsysTerminationOnly' -or $stopped.outerCaptureFailure -ne 'io' -or $stopped.planSha256 -ne $hook.planSha256 -or $stopped.workload.runId -ne $hook.record.workload.runId -or $stopped.rootDevice -ne $hook.record.workload.cgroupDevice -or $stopped.rootInode -ne $hook.record.workload.cgroupInode -or $stopped.configurationSha256 -ne $hook.execution.configurationSha256) { throw 'SIGSYS lost original workload or configuration binding.' }
          if ($terminal.pid -le 1 -or $terminal.signal -ne 31 -or $terminal.terminalStatus -notin @(31,159) -or $terminal.syscall -ne 130 -or $terminal.events -lt 1 -or $terminal.events -gt 4096 -or $terminal.tasks -lt 1 -or $terminal.tasks -gt 64 -or $null -ne $stopped.persistedTrace) { throw 'Original SIGSYS terminal data was not persisted as its own bounded type.' }
          if ($stopped.workerStderr -ne $hook.execution.supervisor.workerStderr -or $stopped.markerOccurrences -ne 1 -or $stopped.stdoutBytes -gt 131072 -or $stopped.stderrBytes -gt 131072 -or $stopped.streamBytes -ne 131072 -or $stopped.nativeDeadlineSeconds -ne 30 -or $stopped.outerDeadlineSeconds -ne 90 -or $stopped.nativeTimeoutDiagnostic -ne $false -or $stopped.nativeOutputLimitDiagnostic -ne $false) { throw 'SIGSYS differs from original worker or fixed stream/deadline bounds.' }
          if ($stopped.memoryMax -ne '268435456' -or $stopped.runMemoryMax -ne '536870912' -or $stopped.swapMax -ne '0' -or $stopped.oomGroup -ne '1' -or $stopped.memoryEvents.oom -ne 0 -or $stopped.memoryEvents.oom_kill -ne 0 -or $stopped.runMemoryEvents.oom -ne 0 -or $stopped.runMemoryEvents.oom_kill -ne 0 -or $stopped.cgroupEvents.populated -ne 0 -or $stopped.limitsModified -ne $false -or $stopped.testSignalInjected -ne $false -or $stopped.signalSourceProvenBySignalAlone -ne $false -or $stopped.canExecute -ne $false) { throw 'SIGSYS was confused with OOM, injected signals, changed policy or execution authority.' }
          if ($stopped.stdoutSha256 -ne $hook.execution.sigsysTermination.stdoutSha256 -or $stopped.stderrSha256 -ne $hook.execution.sigsysTermination.stderrSha256 -or $hook.candidate.tree.planSha256 -ne $hook.planSha256) { throw 'SIGSYS sidecar differs from original streams or failed tree.' }
          $facts.sigsysTerminationObserved = $stopped
        }
        if ($ConfiguredHookFault -eq 'storageFull' -and $hook.candidate.availableBlocks -ne 0) { throw 'Configured candidate blocks were not exhausted.' }
        if ($ConfiguredHookFault -eq 'storageInodes' -and $hook.candidate.availableInodes -ne 0) { throw 'Configured candidate inodes were not exhausted.' }
      } elseif ($ConfiguredFault -ne 'none') {
        if ($facts.serviceSeed.mode -ne $ConfiguredFault -or $facts.serviceSeed.injection.signal -ne 9 -or $facts.serviceSeed.injection.actualApkWriteCommand -ne $true -or $facts.serviceSeed.injection.victimDeathByPidfd -ne $true -or $facts.serviceSeed.record.state -ne 'recoveryRequired') { throw 'Configured actual APK interruption proof invalid.' }
        if ($ConfiguredFault -ne 'coordinator' -and ($facts.serviceSeed.completed.parent.kernelQuiescent -ne $true -or $facts.serviceSeed.completed.coveredRootsRestored -ne $true)) { throw 'Configured parent did not finish original stop and mount cleanup.' }
      } elseif ($ValidateConfiguredLaunch -and !$ValidateConfiguredRuntimeRefusal) {
        foreach ($field in @('fixedProductLaunch',$(if ($ValidateConfiguredUpgrade) { 'actualSignedUpgrade' } else { 'actual23PackageInstall' }),'ownedKernelQuiescence','bothCoveredRootsRestored')) { if ($facts.serviceSeed.checks.$field -ne $true) { throw "Configured launch proof missing $field" } }
        if ($facts.serviceSeed.parent.kernelQuiescent -ne $true -or $facts.serviceSeed.supervisor.workerSuccess -ne $true -or (!$ValidateConfiguredUpgrade -and $facts.serviceSeed.worker.result.execution.assessment.installedChanges -ne 23)) { throw 'Configured fixed product did not complete its isolated installation.' }
        $worker = $facts.serviceSeed.worker
        Assert-PackageTreeEffects $worker $(if ($ValidateConfiguredUpgrade) { 'upgrade' } else { 'install' })
        $policy = $worker.result.materials.scriptPolicy
        if ($policy.scope -ne 'originalWorkerScriptPolicyOnly' -or $policy.planSha256 -ne $worker.planSha256 -or $policy.baselineSha256 -ne $worker.candidateBaseline.manifestSha256 -or $policy.ownerPid -le 1 -or $policy.rootInode -le 0 -or $policy.synchronousEnforcement -ne $false -or $policy.canExecute -ne $false) { throw 'Original worker script policy binding missing.' }
        foreach ($field in @('catalogSha256','policySha256','databaseSha256','archiveSha256','triggersSha256')) {
          if ($policy.$field -notmatch '^[a-f0-9]{64}$') { throw "Original worker script policy digest invalid: $field" }
        }
        $facts.originalWorkerScriptPolicyBound = $true
      }
      if ($ValidateConfiguredUpgrade -and $ConfiguredFault -ne 'none') {
        $upgrade = $facts.serviceSeed
        foreach ($field in @('actualUpgradeInterrupted','failedCandidateReadonly','earlyRecoveryRefused','sourceConfigurationRestored')) { if ($upgrade.checks.$field -ne $true) { throw "Upgrade interruption proof missing $field" } }
        if ($upgrade.plan.action -ne 'upgrade' -or $upgrade.plan.package -ne 'rpcd' -or $upgrade.injection.actualUpgradeCommand -ne $true -or $upgrade.injection.fixedPayloadPid1 -ne $true -or $upgrade.injection.runtimeSha256 -ne $binaryHash -or $upgrade.injection.planSha256 -ne $upgrade.planSha256 -or $upgrade.candidate.readonly -ne $true -or $upgrade.candidate.writeRejected -ne $true -or $upgrade.candidate.tree.planSha256 -ne $upgrade.planSha256 -or @($upgrade.candidate.states.PSObject.Properties).Count -ne 4) { throw 'Actual signed upgrade interruption proof invalid.' }
      } elseif ($ValidateConfiguredUpgrade -and !$ValidateConfiguredUpgradeRefusal) {
        $upgrade = $facts.serviceSeed
        foreach ($field in @('actualProductPid1','originalSealedEntries','customConfigurationPreserved','independentUpgradeStateVerified','sourceConfigurationRestored')) { if ($upgrade.checks.$field -ne $true) { throw "Upgrade proof missing $field" } }
        if ($upgrade.plan.action -ne 'upgrade' -or $upgrade.plan.package -ne 'rpcd' -or $upgrade.worker.result.execution.scope -ne 'candidateUpgradeExecutionOnly' -or $upgrade.independentUpgrade.assessment.upgradedChanges -lt 1 -or $upgrade.independentUpgrade.assessment.downgradedChanges -ne 0 -or $upgrade.independentUpgrade.assessment.removedChanges -ne 0 -or $upgrade.observed.runtimeSha256 -ne $binaryHash -or $upgrade.observed.planSha256 -ne $upgrade.planSha256 -or $upgrade.independentUpgrade.binaryMatchesFrozenPayload -ne $true -or $upgrade.independentUpgrade.frozenPayloadBinarySha256 -ne $upgrade.independentUpgrade.newBinarySha256) { throw 'Actual signed forward upgrade proof invalid.' }
      }
      $null = Invoke-Guest 'sync; umount /root/package-service-tests'
      $commandOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_command --test-threads=1' 2>&1) -join "`n").Trim()
      $commandExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-command-tests.txt", $commandOutput, $utf8)
        if ($commandExit -ne 0 -or $commandOutput -notmatch 'test result: ok\. 30 passed; 0 failed; 0 ignored;' -or $commandOutput -notmatch 'observer_failure_reaps_direct_child \.\.\. ok' -or $commandOutput -notmatch 'event_budget_refusal_is_distinct_and_reaps_the_owned_leader \.\.\. ok' -or $commandOutput -notmatch 'sigsys_data_preserves_terminal_signal_full_syscall_and_existing_error_text \.\.\. ok' -or $commandOutput -notmatch 'sigsys_data_refuses_stop_status_wrong_signal_and_out_of_range_metadata \.\.\. ok' -or $commandOutput -notmatch 'sigsys_exit_reports_original_syscall_without_resuming_following_code \.\.\. ok' -or $commandOutput -notmatch 'compact_trace_data_preserves_real_status_and_existing_error_text \.\.\. ok' -or $commandOutput -notmatch 'trace_data_refuses_unknown_codes_overflows_and_inconsistent_budgets \.\.\. ok' -or $commandOutput -notmatch 'task_budget_refusal_is_distinct_and_stops_live_descendants \.\.\. ok' -or $commandOutput -notmatch 'kernel_ptrace_refusal_prevents_initial_image_from_running \.\.\. ok' -or $commandOutput -notmatch 'observer_stays_on_caller_thread_and_sees_reaped_leader_with_live_descendant \.\.\. ok' -or $commandOutput -notmatch 'observer_unwind_disconnects_handshake_before_scoped_tracer_join \.\.\. ok' -or $commandOutput -notmatch 'late_caller_observation_cannot_return_success_after_final_exit \.\.\. ok' -or $commandOutput -notmatch 'observer_refusal_keeps_partial_output_and_kills_live_descendants \.\.\. ok' -or $commandOutput -notmatch 'late_observer_cannot_accept_completed_command_after_deadline \.\.\. ok' -or $commandOutput -notmatch 'forwarded_streams_are_visible_before_exit_with_partial_writes_and_no_duplicates \.\.\. ok' -or $commandOutput -notmatch 'forwarded_backpressure_obeys_deadline_and_returns_only_unsent_tail \.\.\. ok' -or $commandOutput -notmatch 'forwarded_output_still_enforces_original_stream_limit \.\.\. ok') { throw "Package command bounds/exec supervision coverage incomplete: $commandOutput" }
        $facts.packageCommandTests = 30
        $facts.packageCommandGuardTests = 15
      $launcherOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_bundle::launcher --skip prepared_source_heap_refusal_returns_without_aborting --skip prepared_source_physical_pressure_refuses_and_readmits --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $launcherExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-launcher-tests.txt", $launcherOutput, $utf8)
      if ($launcherExit -ne 0 -or $launcherOutput -notmatch 'test result: ok\. 12 passed; 0 failed; 1 ignored;' -or $launcherOutput -notmatch 'original_image_survives_source_replacement_and_command_owns_its_descriptor \.\.\. ok' -or $launcherOutput -notmatch 'unsafe_sources_and_changed_snapshot_mode_are_refused \.\.\. ok' -or $launcherOutput -notmatch 'refuses_unknown_transitive_dependencies_and_loader_search_paths \.\.\. ok' -or $launcherOutput -notmatch 'dependency_snapshots_survive_source_changes_and_describe_private_startup \.\.\. ok' -or $launcherOutput -notmatch 'refuses_unsafe_sources_and_redirected_selectors_or_ancestors \.\.\. ok' -or $launcherOutput -notmatch 'dependency_snapshots_reject_changed_mode_and_foreign_owner_process \.\.\. ok' -or $launcherOutput -notmatch 'sealed_launcher_view_preserves_parser_results_and_releases_mappings \.\.\.' -or !$launcherOutput.Contains('sealed_launcher_map_refusal=ENOMEM;sourceBytes=8388608;extraAddressSpaceBytes=4194304;handlesAndMappingsUnchanged=true') -or $launcherOutput -notmatch 'sealed_launcher_view_mapping_shortage_returns_without_leaking \.\.\.') { throw "Sealed outer launcher coverage incomplete: $launcherOutput" }
      $facts.packageCandidateLauncherTests = 12
      $mappingProofs = [regex]::Matches($launcherOutput, 'launcher_mapping_identity_proof=(\{[^\r\n]*\})')
      if ($mappingProofs.Count -ne 1) { throw 'Launcher mapping identity/lifetime proof missing.' }
      $mappingProof = $mappingProofs[0].Groups[1].Value | ConvertFrom-Json
      if ($mappingProof.status -ne 'PASS' -or $mappingProof.scope -ne 'testMappingIdentityAndActualViewLifetimeOnly' -or $mappingProof.foreignDeviceSameInodeMappings -ne 4 -or $mappingProof.legacyCount -ne 4 -or $mappingProof.correctedCount -ne 0 -or $mappingProof.actualViewCases -ne 10 -or $mappingProof.liveMappingsEach -ne 1 -or $mappingProof.mappingsAfterEachDrop -ne 0 -or !$mappingProof.parserResultsPreserved -or !$mappingProof.handlesAndOffsetsUnchanged -or $mappingProof.productionBehaviorChanged) { throw 'Launcher mapping identity/lifetime proof invalid.' }
      $facts.launcherMappingIdentityProof = $mappingProof

      $facts.packageLauncherSealedViewTests = 2
      $diagnosticsOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_diagnostics --test-threads=1' 2>&1) -join "`n").Trim()
      $diagnosticsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-diagnostics-tests.txt", $diagnosticsOutput, $utf8)
      if ($diagnosticsExit -ne 0 -or $diagnosticsOutput -notmatch 'test result: ok\. 16 passed; 0 failed; 0 ignored;' -or $diagnosticsOutput -notmatch 'actual_schema_three_fixture_reopens_trace_without_inventing_sigsys_data \.\.\. ok' -or $diagnosticsOutput -notmatch 'typed_sigsys_reopens_original_terminal_data_without_changing_slot_or_stream_limits \.\.\. ok' -or $diagnosticsOutput -notmatch 'stopped_record_refuses_checksum_valid_sigsys_substitution \.\.\. ok' -or $diagnosticsOutput -notmatch 'actual_schema_one_and_two_fixture_reopens_without_inventing_trace_data \.\.\. ok' -or $diagnosticsOutput -notmatch 'stop_slot_cannot_replace_the_captured_trace_cause_even_with_valid_checksum \.\.\. ok' -or $diagnosticsOutput -notmatch 'typed_trace_cause_reopens_after_stop_with_original_slot_and_stream_limits \.\.\. ok') { throw "Candidate diagnostics coverage incomplete: $diagnosticsOutput" }
      $facts.packageCandidateDiagnosticsTests = 16
      $inputsOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_inputs --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $inputsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-inputs-tests.txt", $inputsOutput, $utf8)
      if ($inputsExit -ne 0 -or $inputsOutput -notmatch 'test result: ok\. 11 passed; 0 failed; 1 ignored;' -or $inputsOutput -notmatch 'observed_source_snapshots_stream_edges_and_keep_authenticated_capture \.\.\. ok' -or $inputsOutput -notmatch 'input_pages_round_every_copy_and_preserve_original_limits \.\.\. ok' -or $inputsOutput -notmatch 'input_layout_counts_shared_parents_and_checks_actual_copy_lengths \.\.\. ok' -or $inputsOutput -notmatch 'snapshots_bind_plan_and_destinations_while_source_edits_cannot_change_sealed_bytes \.\.\. ok') { throw "Private input data and object budget coverage incomplete: $inputsOutput" }
      $facts.packageCandidateInputTests = 11
      foreach ($testName in @('streamed_snapshots_cover_chunk_edges_without_moving_source_offset','stream_errors_close_partial_snapshots_and_never_publish_changed_bytes','real_inputs_capture_succeeds_when_a_whole_file_heap_copy_cannot_fit','real_kernel_write_refusal_closes_the_unpublished_stream')) {
        if (!$inputsOutput.Contains("package_candidate_inputs::stream::tests::$testName")) { throw 'Input stream test inventory incomplete.' }
      }
      $memoryProof = [regex]::Matches($inputsOutput, 'input_stream_memory_proof=(\{[^\r\n]*\})')
      $writeProof = [regex]::Matches($inputsOutput, 'input_stream_write_proof=(\{[^\r\n]*\})')
      if ($memoryProof.Count -ne 1 -or $writeProof.Count -ne 1) { throw 'Input stream subprocess proof missing or duplicate.' }
      $memoryProof = $memoryProof[0].Groups[1].Value | ConvertFrom-Json
      $writeProof = $writeProof[0].Groups[1].Value | ConvertFrom-Json
      if ($memoryProof.status -ne 'PASS' -or $memoryProof.scratchBytes -ne 8192 -or $memoryProof.totalSealedBytes -ne 33554432 -or $memoryProof.inputBytes -le 32505856 -or !$memoryProof.wholeFileAllocationRefused -or !$memoryProof.originalInputsCapture -or $memoryProof.fullTransactionMemoryBudget -or $writeProof.status -ne 'PASS' -or $writeProof.errno -ne 27 -or !$writeProof.partialDestinationClosed) { throw 'Input stream real-kernel behavior incomplete.' }
      $facts.inputStreamMemoryProbe = $memoryProof
      $facts.inputStreamWriteProbe = $writeProof
      $apkEntryOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_apk --test-threads=1' 2>&1) -join "`n").Trim()
      $apkEntryExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-apk-tests.txt", $apkEntryOutput, $utf8)
      if ($apkEntryExit -ne 0 -or $apkEntryOutput -notmatch 'test result: ok\. 9 passed; 0 failed; 0 ignored;') { throw "Candidate APK entry coverage incomplete: $apkEntryOutput" }
      $facts.packageCandidateApkTests = 9
      $executionOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_execution --test-threads=1' 2>&1) -join "`n").Trim()
      $executionExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-execution-tests.txt", $executionOutput, $utf8)
      if ($executionExit -ne 0 -or $executionOutput -notmatch 'test result: ok\. 8 passed; 0 failed; 0 ignored;') { throw "Candidate execution assessment coverage incomplete: $executionOutput" }
      $facts.packageCandidateExecutionTests = 8
      $workerOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_worker --test-threads=1' 2>&1) -join "`n").Trim()
      $workerExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-worker-tests.txt", $workerOutput, $utf8)
      if ($workerExit -ne 0 -or $workerOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw "Candidate worker workspace coverage incomplete: $workerOutput" }
      $facts.packageCandidateWorkerTests = 1
      $parentOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_parent --test-threads=1' 2>&1) -join "`n").Trim()
      $parentExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-parent-tests.txt", $parentOutput, $utf8)
      if ($parentExit -ne 0 -or $parentOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw "Candidate parent coverage incomplete: $parentOutput" }
      $facts.packageCandidateParentTests = 1
      $materialsOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_materials --test-threads=1' 2>&1) -join "`n").Trim()
      $materialsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-materials-tests.txt", $materialsOutput, $utf8)
      if ($materialsExit -ne 0 -or $materialsOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw "Candidate materials coverage incomplete: $materialsOutput" }
      $facts.packageCandidateMaterialsTests = 3
      $publicationOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_artifacts::candidate --test-threads=1' 2>&1) -join "`n").Trim()
      $publicationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-publication-tests.txt", $publicationOutput, $utf8)
      if ($publicationExit -ne 0 -or $publicationOutput -notmatch 'test result: ok\. 4 passed; 0 failed; 0 ignored;') { throw "Candidate input publication coverage incomplete: $publicationOutput" }
      $facts.packageCandidatePublicationTests = 4
      $buildOutput = ((& ssh @sshArguments 'ELYSIUM_BACKUP_TEST_ROOT=/root /tmp/package-backup-tests package_artifacts::build --nocapture --test-threads=1' 2>&1) -join "`n").Trim()
      $buildExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-build-tests.txt", $buildOutput, $utf8)
      if ($buildExit -ne 0 -or $buildOutput -notmatch 'test result: ok\. 5 passed; 0 failed; 0 ignored;' -or $buildOutput -notmatch 'actual_restore_budget_proof=') { throw "Candidate runtime construction coverage incomplete: $buildOutput" }
      $facts.packageCandidateBuildTests = 5
      $restoreProofMatches = [regex]::Matches($buildOutput, 'actual_restore_budget_proof=(\{[^\r\n]*\})')
      if ($restoreProofMatches.Count -ne 1) { throw 'Exactly one actual restore volume proof required.' }
      $restoreProof = $restoreProofMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($restoreProof.status -ne 'PASS' -or $restoreProof.scope -ne 'heldActualRestoreVolumeOnly' -or $restoreProof.sourceBytes -gt 1048576 -or $restoreProof.sourceBytes -le 0 -or $restoreProof.sourceDevice -eq $restoreProof.actualTargetDevice -or $restoreProof.actualTargetBytes -lt $restoreProof.actualTargetRequiredBytes -or $restoreProof.freeFloorBytes -ne 16777216 -or $restoreProof.inodeReserve -ne 128 -or $restoreProof.canExecute -ne $false) { throw 'Actual restore volume budget bounds invalid.' }
      foreach ($field in @('sourceReadonly', 'oldSourceBudgetRefused', 'actualTargetReconstructed', 'sourceUnchanged', 'lowActualTargetRefused', 'nonDirectoryTargetRefused')) { if ($restoreProof.$field -ne $true) { throw "Actual restore volume proof missing: $field" } }
      $facts.actualRestoreBudgetProof = $restoreProof
      $preparationOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_prepare --test-threads=1' 2>&1) -join "`n").Trim()
      $preparationExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-prepare-tests.txt", $preparationOutput, $utf8)
      if ($preparationExit -ne 0 -or $preparationOutput -notmatch 'test result: ok\. 5 passed; 0 failed; 0 ignored;' -or $preparationOutput -notmatch 'recovery_budget_combines_backup_and_one_restore_without_reusing_free_space \.\.\. ok' -or $preparationOutput -notmatch 'recovery_budget_refuses_missing_root_overflow_or_changed_allocation_units \.\.\. ok') { throw "Candidate preparation and joint recovery coverage incomplete: $preparationOutput" }
      $facts.packageCandidatePrepareTests = 5
      $inheritedOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_inherited_handles --test-threads=1' 2>&1) -join "`n").Trim()
      $inheritedExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-inherited-handles-tests.txt", $inheritedOutput, $utf8)
      if ($inheritedExit -ne 0 -or $inheritedOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw "Inherited descriptor coverage incomplete: $inheritedOutput" }
      $facts.packageInheritedHandlesTests = 3
      $resourcesOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_resources --test-threads=1' 2>&1) -join "`n").Trim()
      $resourcesExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-resources-tests.txt", $resourcesOutput, $utf8)
      if ($resourcesExit -ne 0 -or $resourcesOutput -notmatch 'test result: ok\. 6 passed; 0 failed; 0 ignored;') { throw "Service resources coverage incomplete: $resourcesOutput" }
      $facts.packageCandidateResourcesTests = 6
      $entryOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_entry --skip package_candidate_entry::byte_limit_tests:: --test-threads=1' 2>&1) -join "`n").Trim()
      [IO.File]::WriteAllText("$evidence/package-candidate-entry-tests.txt", $entryOutput, $utf8)
      if ($LASTEXITCODE -ne 0 -or $entryOutput -notmatch '1 passed; 0 failed') { throw 'Fixed candidate entry report bound tests failed.' }
      $facts.packageCandidateEntryTests = 1
      $runtimeOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_runtime --skip package_candidate_runtime::exec_guard::image_cache_tests:: --nocapture --test-threads=1' 2>&1) -join "`n").Trim()
      $runtimeExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-runtime-tests.txt", $runtimeOutput, $utf8)
      if ($runtimeExit -ne 0 -or $runtimeOutput -notmatch 'test result: ok\. 43 passed; 0 failed; 4 ignored;' -or !$runtimeOutput.Contains('fresh_runtime_capture_avoids_complete_heap_under_data_limit') -or !$runtimeOutput.Contains('fresh_runtime_stream_authenticates_chunk_edges_and_preserves_frozen_identity') -or !$runtimeOutput.Contains('received_sealed_runtime_preserves_original_identity_digest_and_offset_at_bounds') -or !$runtimeOutput.Contains('received_runtime_refuses_bad_digest_plan_elf_seals_links_and_owner_without_leaks') -or !$runtimeOutput.Contains('sealed_read_only_view_requires_full_seals_exact_length_and_releases_mapping') -or !$runtimeOutput.Contains('received_runtime_avoids_complete_heap_under_data_limit') -or $runtimeOutput -notmatch 'runtime_data_rounds_each_copy_and_charges_links_without_deduplication \.\.\. ok' -or $runtimeOutput -notmatch 'runtime_data_refuses_one_page_over_and_overflow_with_original_capacity \.\.\. ok' -or $runtimeOutput -notmatch 'runtime_data_report_uses_the_original_runner_and_does_not_mutate_mount_limits \.\.\. ok' -or $runtimeOutput -notmatch 'runtime_data_over_capacity_refuses_install_before_any_mount_or_copy \.\.\. ok' -or $runtimeOutput -notmatch 'helper_payload_requires_actual_process_root_and_exact_unified_cgroup \.\.\. ok' -or $runtimeOutput -notmatch 'actual_helper_exec_rejects_modified_shell_before_script_side_effect \.\.\. ok' -or $runtimeOutput -notmatch 'helper_image_requires_original_bytes_and_rejects_anonymous_or_fd_scripts \.\.\. ok' -or $runtimeOutput -notmatch 'actual_exec_refuses_changed_loader_environment_before_userspace_output \.\.\. ok' -or $runtimeOutput -notmatch 'actual_exec_refuses_startup_environment_before_shell_output \.\.\. ok' -or $runtimeOutput -notmatch 'actual_exec_refuses_unapproved_helper_shell_entry_before_body \.\.\. ok' -or $runtimeOutput -notmatch 'init_redirect_actual_exec_consumes_seal_with_exact_stack_and_other_operands \.\.\. ok' -or $runtimeOutput -notmatch 'init_redirect_actual_exec_refuses_changed_frame_or_oversize_alias_before_body \.\.\. ok' -or $runtimeOutput -notmatch 'helper_applets_accept_fixed_names_and_preserve_data_operands \.\.\. ok' -or $runtimeOutput -notmatch 'helper_applets_refuse_unlisted_launchers_management_network_and_aliases \.\.\. ok' -or $runtimeOutput -notmatch 'helper_applets_actual_exec_refuses_unknown_name_before_body_output \.\.\. ok' -or $runtimeOutput -notmatch 'helper_flock_only_accepts_frozen_procd_descriptor_and_never_a_command \.\.\. ok' -or $runtimeOutput -notmatch 'program_sources_reject_file_options_in_clusters_late_options_and_multicall_forms \.\.\. ok' -or $runtimeOutput -notmatch 'program_file_options_are_rejected_at_actual_exec_before_userspace \.\.\. ok' -or $runtimeOutput -notmatch 'runtime_inode_refusal_precedes_profile_publication_child_return_and_mount \.\.\. ok') { throw "Candidate executable protection coverage incomplete: $runtimeOutput" }
      $facts.packageCandidateRuntimeTests = 43

      $runtimeReceiveProofs=[regex]::Matches($runtimeOutput,'runtime_receive_data_observation=(\{[^\r\n]*\})')
      if($runtimeReceiveProofs.Count -ne 1){throw 'Actual sealed Runtime receive data-limit proof missing'}
      $runtimeReceiveProof=$runtimeReceiveProofs[0].Groups[1].Value|ConvertFrom-Json
      if($runtimeReceiveProof.status -ne 'PASS' -or $runtimeReceiveProof.variant -ne 'product' -or $runtimeReceiveProof.scope -ne 'actualPrivateRuntimeReceiveUnderDataLimitOnly' -or $runtimeReceiveProof.sourceBytes -ne 8388608 -or $runtimeReceiveProof.sourceSha256 -ne 'ac3af9e019465bacdc1f2eeda9b9b172bb14cfd6b66fa6cdbd5cbb159d003491' -or $runtimeReceiveProof.extraDataBytes -ne 4194304 -or !$runtimeReceiveProof.wholeHeapAllocationRefused -or !$runtimeReceiveProof.readOnlyMappingAccepted -or !$runtimeReceiveProof.received -or $runtimeReceiveProof.errno -ne 0 -or !$runtimeReceiveProof.handlesUnchangedExceptConsumedInput -or !$runtimeReceiveProof.mappingsUnchanged -or !$runtimeReceiveProof.observerOffsetUnchanged -or !$runtimeReceiveProof.sourceMetadataUnchanged -or !$runtimeReceiveProof.coreDisabled -or $runtimeReceiveProof.fixtureExecuted -or $runtimeReceiveProof.physicalMemoryPeakMeasured -or $runtimeReceiveProof.validTransactionPerformanceClaimed -or $runtimeReceiveProof.originalUnhandledAbortClaimed -or $runtimeReceiveProof.wholeProductReleaseConfiguration -or $runtimeReceiveProof.fullTransactionMemoryBudget){throw 'Actual sealed Runtime receive data-limit proof invalid'}
      $facts.runtimeReceiveDataLimitTests=1
      $facts.runtimeReceiveDataLimitProof=$runtimeReceiveProof

      $runtimeFreshDataProofs=[regex]::Matches($runtimeOutput,'runtime_fresh_data_observation=(\{[^\r\n]*\})')
      if($runtimeFreshDataProofs.Count -ne 1){throw 'Actual fresh Runtime data-limit proof missing'}
      $runtimeFreshDataProof=$runtimeFreshDataProofs[0].Groups[1].Value|ConvertFrom-Json
      if($runtimeFreshDataProof.status -ne 'PASS' -or $runtimeFreshDataProof.variant -ne 'product' -or $runtimeFreshDataProof.scope -ne 'actualPrivateRuntimeCaptureUnderDataLimitOnly' -or $runtimeFreshDataProof.sourceBytes -ne 8388608 -or $runtimeFreshDataProof.sourceSha256 -ne 'ac3af9e019465bacdc1f2eeda9b9b172bb14cfd6b66fa6cdbd5cbb159d003491' -or $runtimeFreshDataProof.extraDataBytes -ne 4194304 -or !$runtimeFreshDataProof.wholeHeapAllocationRefused -or !$runtimeFreshDataProof.addressSpaceLimitUnchanged -or !$runtimeFreshDataProof.captured -or $runtimeFreshDataProof.errno -ne 0 -or !$runtimeFreshDataProof.handlesUnchanged -or !$runtimeFreshDataProof.mappingsUnchanged -or !$runtimeFreshDataProof.observerOffsetUnchanged -or !$runtimeFreshDataProof.sourceMetadataUnchanged -or !$runtimeFreshDataProof.coreDisabled -or $runtimeFreshDataProof.fixtureExecuted -or $runtimeFreshDataProof.physicalMemoryPeakMeasured -or $runtimeFreshDataProof.validTransactionPerformanceClaimed -or $runtimeFreshDataProof.originalUnhandledAbortClaimed -or $runtimeFreshDataProof.wholeProductReleaseConfiguration -or $runtimeFreshDataProof.fullTransactionMemoryBudget){throw 'Actual fresh Runtime data-limit proof invalid'}
      $facts.runtimeFreshDataLimitTests=1
      $facts.runtimeFreshDataLimitProof=$runtimeFreshDataProof


        $facts.packageHelperAppletTests = 6
        $facts.packageInitRedirectTests = 2
        $initRaceOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_runtime::exec_guard::init_redirect::tests::init_redirect_source_rewrite_after_exec_check_cannot_replace_consumed_body --exact --ignored --test-threads=1' 2>&1) -join "`n").Trim()
        $initRaceExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/package-init-source-race-tests.txt", $initRaceOutput, $utf8)
        if ($initRaceExit -ne 0 -or $initRaceOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $initRaceOutput -notmatch 'init_redirect_source_rewrite_after_exec_check_cannot_replace_consumed_body \.\.\. ok') { throw "Post-check init rewrite proof incomplete: $initRaceOutput" }
        $facts.packageInitSourceRaceTests = 1
        $chainOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_runtime::exec_guard::helper_applets::tests::frozen_awk_command_chains_refuse_unapproved_shell_before_output --exact --ignored --test-threads=1' 2>&1) -join "`n").Trim()
        $chainExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/package-helper-command-chain-tests.txt", $chainOutput, $utf8)
        if ($chainExit -ne 0 -or $chainOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $chainOutput -notmatch 'frozen_awk_command_chains_refuse_unapproved_shell_before_output \.\.\. ok') { throw "Frozen command-chain rejection proof incomplete: $chainOutput" }
        $facts.packageHelperCommandChainTests = 1
        $programSourceOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_runtime::exec_guard::helper_applets::tests::frozen_program_files_refuse_awk_and_sed_sources_before_output --exact --ignored --test-threads=1' 2>&1) -join "`n").Trim()
        $programSourceExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/package-helper-program-source-tests.txt", $programSourceOutput, $utf8)
        if ($programSourceExit -ne 0 -or $programSourceOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $programSourceOutput -notmatch 'frozen_program_files_refuse_awk_and_sed_sources_before_output \.\.\. ok') { throw "Frozen program-file source rejection incomplete: $programSourceOutput" }
        $facts.packageHelperProgramFileTests = 1



      $nativeOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_native --skip prepared_source_heap_refusal_returns_without_aborting --skip prepared_source_physical_pressure_refuses_and_readmits --skip aggregate_capacity_refuses_before_touching_late_shell_source --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $nativeExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-native-tests.txt", $nativeOutput, $utf8)
      if ($nativeExit -ne 0 -or $nativeOutput -notmatch 'test result: ok\. 13 passed; 0 failed; 0 ignored;' -or !$nativeOutput.Contains('native_total_capacity_accepts_exact_boundary_and_refuses_one_more_byte') -or $nativeOutput -notmatch 'runtime_inode_graph_matches_copied_tree_at_capacity_and_one_over \.\.\. ok') { throw "Native APK/BusyBox image sealing coverage incomplete: $nativeOutput" }
      $facts.packageCandidateNativeTests = 13

      $toolDataProofs=@([regex]::Matches(($launcherOutput+"`n"+$nativeOutput),'tool_capture_data_proof=(\{[^\r\n]*\})')|ForEach-Object{$_.Groups[1].Value|ConvertFrom-Json})
      if($toolDataProofs.Count -ne 3){throw 'Three concrete streamed tool DATA proofs required'}
      $expectedToolSourceHashes=@{'nativeToolSourceCaptureDataOnly'='88f9158e24aad00270570d2168c537565e54b55d7939f0dd6ea0fd39622c0359';'launcherToolSourceCaptureDataOnly'='524f969756a725fadcd753dc34161bcec31cb286996e24b011ffb904ba3418fe';'launcherDependenciesSourceCaptureDataOnly'='79f7f3f1dfa70c4a1299e5aa55a9cf7afa58dfe93698322035b1ee00d6a85de0'}
      $seenToolSourceScopes=@{}
      foreach($proof in $toolDataProofs){
        if(!$expectedToolSourceHashes.ContainsKey($proof.scope) -or $seenToolSourceScopes.ContainsKey($proof.scope)){throw 'Missing or repeated concrete tool DATA scope'}
        if($proof.status -ne 'PASS' -or $proof.sourceBytes -ne 7340032 -or $proof.sourceSha256 -ne $expectedToolSourceHashes[$proof.scope] -or $proof.extraDataBytes -ne 4194304 -or !$proof.wholeHeapAllocationRefused -or !$proof.captured -or $proof.errno -ne 0 -or !$proof.handlesUnchanged -or !$proof.mappingsUnchanged -or !$proof.sourceMetadataUnchanged -or !$proof.observerOffsetUnchanged -or !$proof.addressSpaceLimitUnchanged -or !$proof.coreDisabled -or $proof.fixtureExecuted -or $proof.physicalMemoryPeakMeasured -or $proof.fullTransactionMemoryBudget){throw 'Streamed tool DATA proof invalid'}
        $seenToolSourceScopes[$proof.scope]=$true
      }
      $facts.streamedToolSourceDataLimitTests=3
      $facts.streamedToolSourceDataLimitProofs=$toolDataProofs

      $hooksOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_hooks --test-threads=1' 2>&1) -join "`n").Trim()
      $hooksExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-hooks-tests.txt", $hooksOutput, $utf8)
      if ($hooksExit -ne 0 -or $hooksOutput -notmatch 'test result: ok\. 6 passed; 0 failed; 0 ignored;' -or !$hooksOutput.Contains('native_remaining_budget_keeps_empty_hooks_and_original_four_mib_limit') -or $hooksOutput -notmatch 'streamed_source_capture_keeps_original_boundaries_and_snapshots \.\.\. ok') { throw "Global commit-hook snapshot coverage incomplete: $hooksOutput" }
      $facts.packageCandidateHooksTests = 6
      $selectorsOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_selectors --test-threads=1' 2>&1) -join "`n").Trim()
      $selectorsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-selectors-tests.txt", $selectorsOutput, $utf8)
      if ($selectorsExit -ne 0 -or $selectorsOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw "Interpreter selector coverage incomplete: $selectorsOutput" }
      $facts.packageCandidateSelectorsTests = 3
      $shellOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_shell --test-threads=1' 2>&1) -join "`n").Trim()
      $shellExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-shell-tests.txt", $shellOutput, $utf8)
      if ($shellExit -ne 0 -or $shellOutput -notmatch 'test result: ok\. 8 passed; 0 failed; 0 ignored;' -or !$shellOutput.Contains('native_remaining_budget_counts_function_directory_second_copies') -or $shellOutput -notmatch 'streamed_source_capture_keeps_original_boundaries_and_snapshots \.\.\. ok') { throw "Shell entry coverage incomplete: $shellOutput" }
      $facts.packageCandidateShellTests = 8
      $fallbackOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_exec --test-threads=1' 2>&1) -join "`n").Trim()
      $fallbackExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-script-exec-tests.txt", $fallbackOutput, $utf8)
      if ($fallbackExit -ne 0 -or $fallbackOutput -notmatch 'test result: ok\. 5 passed; 0 failed; 0 ignored;') { throw "APK disk fallback coverage incomplete: $fallbackOutput" }
      $facts.packageCandidateScriptExecTests = 5
      $sealsOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_seals --test-threads=1' 2>&1) -join "`n").Trim()
      $sealsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-candidate-script-seals-tests.txt", $sealsOutput, $utf8)
      if ($sealsExit -ne 0 -or $sealsOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw "Executable script seal prerequisite coverage incomplete: $sealsOutput" }
      $facts.packageCandidateScriptSealsTests = 3
      $archiveOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy:: --skip commit_hook_stream_keeps_original_length_and_inventory_boundaries --skip installed_digest_stack_decode_preserves_original_values_and_errors --skip installed_digest_rejects_large_encoding_under_data_limit --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $archiveExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-script-archive-tests.txt",$archiveOutput,$utf8)
      $archiveProof = [regex]::Matches($archiveOutput,'script_archive_memory_proof=(\{[^\r\n]*\})')
      if($archiveExit -ne 0 -or $archiveOutput -notmatch 'test result: ok\. 18 passed; 0 failed; 0 ignored;' -or $archiveProof.Count -ne 1){throw 'Installed script archive streaming coverage incomplete'}
      $archiveProof=$archiveProof[0].Groups[1].Value|ConvertFrom-Json
      if($archiveProof.status -ne 'PASS' -or $archiveProof.scope -ne 'installedScriptArchiveOnly' -or $archiveProof.decompressedBytes -ne 33554432 -or $archiveProof.extraAddressSpace -ne 4194304 -or $archiveProof.wholeArchiveAllocationRefused -ne $true -or $archiveProof.originalInspectInstalled -ne $true -or $archiveProof.archiveEntries -ne 1 -or $archiveProof.processSurvived -ne $true -or $archiveProof.coreDisabled -ne $true -or $archiveProof.fullTransactionMemoryBudget -ne $false){throw 'Installed script archive original memory proof invalid'}
      $facts.scriptArchiveTests=18
      $facts.scriptArchiveMemoryProof=$archiveProof
      $bodyOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy::memfd --test-threads=1' 2>&1) -join "`n").Trim()
      $bodyExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-script-body-tests.txt", $bodyOutput, $utf8)
      if ($bodyExit -ne 0 -or $bodyOutput -notmatch 'test result: ok\. 3 passed; 0 failed; 0 ignored;') { throw "Prepared script body coverage incomplete: $bodyOutput" }
      $facts.packageScriptBodyTests = 3
        $workerPolicyOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy --skip loop_memory_tests:: --skip payload_scope:: --skip effect_classification:: --skip archive_input::tests:: --skip large_sources_prepare_without_a_whole_compressed_archive_copy --skip original_policy_database_heap_refusal_returns_without_aborting --skip short_database_records_prepare_without_per_line_heap_arrays --skip inventory_metadata_is_validated_without_retaining_unused_lists --skip deep_installed_paths_refuse_before_unbounded_parent_allocation --skip long_installed_paths_prepare_without_spare_capacity_or_merge_copies --skip actual_policy_source_pressure_refuses_and_readmits --skip long_path_policy_and_pax_metadata_prepare_under_data_limit --skip metadata_windows_keep_original_outcomes_under_data_limit --skip sparse_archive_refuses_under_four_mib_data_limit --skip installed_init_checksum_stack_decode_preserves_original_values_and_errors --skip installed_init_checksum_rejects_large_encoding_under_data_limit --test-threads=1' 2>&1) -join "`n").Trim()
        $workerPolicyExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/package-worker-script-policy-tests.txt", $workerPolicyOutput, $utf8)
        if ($workerPolicyExit -ne 0 -or $workerPolicyOutput -notmatch 'test result: ok\. 21 passed; 0 failed; 0 ignored;' -or $workerPolicyOutput -notmatch 'canonical_digest_keeps_original_sorted_keys_and_escaped_bytes \.\.\. ok' -or $workerPolicyOutput -notmatch 'exec_stop_rejects_wrong_body_weak_seals_or_identity_before_side_effects \.\.\. ok' -or $workerPolicyOutput -notmatch 'catalog_binds_all_artifacts_and_rejects_modified_bodies_paths_or_identity \.\.\. ok' -or $workerPolicyOutput -notmatch 'selected_bodies_are_sealed_nonexecutable_and_bound_to_owner_plan_and_baseline \.\.\. ok' -or $workerPolicyOutput -notmatch 'removal_prepares_no_target_bodies_and_public_report_cannot_replace_held_state \.\.\. ok' -or $workerPolicyOutput -notmatch 'installed_init_ownership_requires_exact_version_digest_and_unique_flat_path \.\.\. ok' -or $workerPolicyOutput -notmatch 'installed_init_capture_rejects_changed_bytes_links_and_unsafe_metadata \.\.\. ok' -or $workerPolicyOutput -notmatch 'installed_init_seals_survive_source_mutation_and_bind_process_plan_baseline \.\.\. ok' -or $workerPolicyOutput -notmatch 'packages_without_owned_init_files_prepare_nothing_and_do_not_read_target_paths \.\.\. ok' -or $workerPolicyOutput -notmatch 'init_aliases_copy_original_seals_and_select_only_transaction_owned_offline_actions \.\.\. ok' -or $workerPolicyOutput -notmatch 'init_aliases_refuse_reserved_paths_or_wrong_original_bindings_before_publication \.\.\. ok' -or $workerPolicyOutput -notmatch 'reviewed_mwan3_relocation_changes_only_two_exact_lines_in_each_phase \.\.\. ok' -or $workerPolicyOutput -notmatch 'reviewed_mwan3_relocation_refuses_changed_version_path_bytes_or_phase \.\.\. ok' -or $workerPolicyOutput -notmatch 'reviewed_mwan3_aliases_require_complete_owned_library_chain_and_safe_directory_shape \.\.\. ok' -or $workerPolicyOutput -notmatch 'installed_reviewed_libraries_require_owned_checksum_mode_and_fixed_package_version \.\.\. ok') { throw "Original worker script policy coverage incomplete: $workerPolicyOutput" }
        $catalogOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy::catalog --test-threads=1' 2>&1) -join "`n").Trim()
        $catalogExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/package-script-catalog-tests.txt", $catalogOutput, $utf8)
        if ($catalogExit -ne 0 -or $catalogOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw "Frozen script catalog coverage incomplete: $catalogOutput" }
        $hookStreamOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy::tests::commit_hook_stream_keeps_original_length_and_inventory_boundaries --exact --test-threads=1' 2>&1) -join [Environment]::NewLine).Trim()
      $hookStreamExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-commit-hook-stream-tests.txt", $hookStreamOutput, $utf8)
      if ($hookStreamExit -ne 0 -or $hookStreamOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $hookStreamOutput -notmatch 'commit_hook_stream_keeps_original_length_and_inventory_boundaries \.\.\. ok') { throw "Commit hook streaming boundaries failed: $hookStreamOutput" }
      $facts.packageCommitHookStreamTests = 1

      $digestCompatibilityOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy::tests::installed_digest_stack_decode_preserves_original_values_and_errors --exact --test-threads=1' 2>&1) -join "`n").Trim()
      $digestCompatibilityExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-installed-digest-compatibility-tests.txt", $digestCompatibilityOutput, $utf8)
      if ($digestCompatibilityExit -ne 0 -or $digestCompatibilityOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Original installed digest compatibility failed.' }
      $digestDataOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy::tests::installed_digest_rejects_large_encoding_under_data_limit --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $digestDataExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-installed-digest-data-tests.txt", $digestDataOutput, $utf8)
      $digestProofs = @([regex]::Matches($digestDataOutput, 'q1_digest_data_proof=(\{[^\r\n]*\})') | ForEach-Object { $_.Groups[1].Value | ConvertFrom-Json })
      if ($digestDataExit -ne 0 -or $digestDataOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $digestProofs.Count -ne 1) { throw 'Installed digest data-limit proof missing.' }
      $digestProof = $digestProofs[0]
      if ($digestProof.status -ne 'PASS' -or $digestProof.scope -ne 'boundedInstalledDigestDataOnly' -or $digestProof.inputBytes -ne 8388610 -or $digestProof.inputSha256 -ne '5d1b0124e4c8cc79a616b510782799f6296578065711becce385f4d8e38aef62' -or $digestProof.extraDataBytes -ne 4194304 -or !$digestProof.largeAllocationRefused -or $digestProof.originalError -ne 'unsupportedInstalledDigest' -or !$digestProof.sourceHashAndLengthUnchanged -or !$digestProof.handlesUnchanged -or !$digestProof.coreDisabled -or !$digestProof.dataLimitRestored -or !$digestProof.addressSpaceLimitUnchanged -or $digestProof.fixtureExecuted -or $digestProof.physicalMemoryMeasured -or $digestProof.fullTransactionMemoryBudget -or $digestProof.canExecute) { throw 'Installed digest data-limit boundaries differ.' }
      $facts.installedDigestCompatibilityTests = 1
      $facts.installedDigestDataLimit = $digestProof

      $initChecksumCompatibilityOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::init_installed::tests::installed_init_checksum_stack_decode_preserves_original_values_and_errors --exact --test-threads=1' 2>&1) -join "`n").Trim()
      $initChecksumCompatibilityExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-init-checksum-compatibility-tests.txt", $initChecksumCompatibilityOutput, $utf8)
      if ($initChecksumCompatibilityExit -ne 0 -or $initChecksumCompatibilityOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Original installed digest compatibility failed.' }
      $initChecksumDataOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_script_policy::init_installed::tests::installed_init_checksum_rejects_large_encoding_under_data_limit --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $initChecksumDataExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-init-checksum-data-tests.txt", $initChecksumDataOutput, $utf8)
      $initChecksumProofs = @([regex]::Matches($initChecksumDataOutput, 'init_checksum_data_proof=(\{[^\r\n]*\})') | ForEach-Object { $_.Groups[1].Value | ConvertFrom-Json })
      if ($initChecksumDataExit -ne 0 -or $initChecksumDataOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $initChecksumProofs.Count -ne 1) { throw 'Installed digest data-limit proof missing.' }
      $initChecksumProof = $initChecksumProofs[0]
      if ($initChecksumProof.status -ne 'PASS' -or $initChecksumProof.scope -ne 'installedInitChecksumDataOnly' -or $initChecksumProof.inputBytes -ne 8388610 -or $initChecksumProof.inputSha256 -ne '5d1b0124e4c8cc79a616b510782799f6296578065711becce385f4d8e38aef62' -or $initChecksumProof.extraDataBytes -ne 4194304 -or !$initChecksumProof.largeAllocationRefused -or $initChecksumProof.originalError -ne 'installed init body preparation differs' -or !$initChecksumProof.sourceHashAndLengthUnchanged -or !$initChecksumProof.handlesUnchanged -or !$initChecksumProof.coreDisabled -or !$initChecksumProof.dataLimitRestored -or !$initChecksumProof.addressSpaceLimitUnchanged -or $initChecksumProof.fixtureExecuted -or $initChecksumProof.physicalMemoryMeasured -or $initChecksumProof.fullTransactionMemoryBudget -or $initChecksumProof.canExecute) { throw 'Installed digest data-limit boundaries differ.' }
      $facts.installedInitChecksumCompatibilityTests = 1
      $facts.installedInitChecksumDataLimit = $initChecksumProof
      $canonicalCompatibilityOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_policy_canonical::tests --skip canonical_policy_hash_large_report_under_data_limit --test-threads=1' 2>&1) -join "`n").Trim()
      $canonicalCompatibilityExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-canonical-compatibility-tests.txt", $canonicalCompatibilityOutput, $utf8)
      if ($canonicalCompatibilityExit -ne 0 -or $canonicalCompatibilityOutput -notmatch 'test result: ok\. 2 passed; 0 failed; 0 ignored;') { throw 'Canonical policy byte/hash or writer compatibility failed.' }
      $canonicalDataOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_policy_canonical::tests::canonical_policy_hash_large_report_under_data_limit --exact --nocapture --test-threads=1' 2>&1) -join "`n").Trim()
      $canonicalDataExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-canonical-data-tests.txt", $canonicalDataOutput, $utf8)
      if ($canonicalDataExit -ne 0 -or $canonicalDataOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Canonical policy data-limit test failed.' }
      $canonicalProofMatches = [regex]::Matches($canonicalDataOutput, 'policy_canonical_data_proof=(\{[^\r\n]*\})')
      if ($canonicalProofMatches.Count -ne 1) { throw 'Canonical policy data proof missing.' }
      $canonicalProof = $canonicalProofMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($canonicalProof.status -ne 'PASS' -or $canonicalProof.scope -ne 'canonicalPolicyHashOnly' -or $canonicalProof.owners -ne 8192 -or $canonicalProof.patterns -ne 262144 -or $canonicalProof.canonicalSha256 -ne '28e7bf62af93d7a1ee9f4dc92571db33721b8ab7a47a1e9d02e37cff77f1c9d2' -or $canonicalProof.extraDataBytes -ne 4194304 -or !$canonicalProof.largeAllocationRefused -or !$canonicalProof.reportDigestUnchanged -or !$canonicalProof.handlesUnchanged -or !$canonicalProof.coreDisabled -or !$canonicalProof.dataLimitRestored -or !$canonicalProof.addressSpaceLimitUnchanged -or $canonicalProof.fixtureExecuted -or $canonicalProof.physicalMemoryMeasured -or $canonicalProof.fullTransactionMemoryBudget -or $canonicalProof.canExecute) { throw 'Canonical policy data boundaries differ.' }
      $facts.policyCanonicalCompatibilityTests = 2
      $facts.policyCanonicalDataLimit = $canonicalProof


      $patternBoundsOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_script_policy::tests::trigger_patterns_keep_original_bounds_precedence_and_validation --exact --test-threads=1' 2>&1) -join "`n").Trim()
      $patternBoundsExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-trigger-pattern-bounds-tests.txt", $patternBoundsOutput, $utf8)
      if ($patternBoundsExit -ne 0 -or $patternBoundsOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $patternBoundsOutput -notmatch 'trigger_patterns_keep_original_bounds_precedence_and_validation \.\.\. ok') { throw 'Original trigger pattern boundaries changed.' }
      $facts.triggerPatternBoundsTests = 1
      $metadataOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::tests::metadata_windows_keep_original_outcomes_under_data_limit --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $metadataExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-policy-metadata-data-tests.txt", $metadataOutput, $utf8)
      $metadataProofs = @([regex]::Matches($metadataOutput, 'metadata_window_data_proof=(\{[^\r\n]*\})') | ForEach-Object { $_.Groups[1].Value | ConvertFrom-Json })
      if ($metadataExit -ne 0 -or $metadataOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $metadataProofs.Count -ne 3) { throw 'Three original worker metadata DATA cases required.' }
      $metadataCases = @{}
      foreach ($proof in $metadataProofs) {
        if ($proof.case -notin @('dense','large-report','gnu') -or $metadataCases.ContainsKey($proof.case)) { throw 'Unknown or repeated metadata DATA case.' }
        $expectedExtra = if ($proof.case -eq 'gnu') { 41943040 } else { 4194304 }
        $expectedAccepted = $proof.case -eq 'large-report'
        $expectedError = switch ($proof.case) { 'dense' { 'tooManyTriggers' } 'gnu' { 'invalidScriptIdentity' } default { $null } }
        if ($proof.status -ne 'PASS' -or $proof.scope -ne 'originalWorkerPolicyMetadataWindowDataOnly' -or $proof.extraDataBytes -ne $expectedExtra -or $proof.accepted -ne $expectedAccepted -or $proof.error -ne $expectedError -or $proof.canonicalBindingBytesPreserved -ne $expectedAccepted -or !$proof.largeAllocationRefused -or !$proof.originalWorkerPolicySnapshot -or !$proof.dataLimitRestoredAfterSnapshot -or !$proof.sourceMetadataAndHashesUnchanged -or !$proof.handlesUnchanged -or !$proof.addressSpaceLimitUnchanged -or !$proof.coreDisabled -or $proof.fixtureExecuted -or $proof.physicalPeakMeasured -or $proof.fullTransactionMemoryBudget -or $proof.canExecute -or @($proof.sourceFiles).Count -ne 3) { throw 'Original metadata DATA proof invalid.' }
        foreach ($source in $proof.sourceFiles) { if ($source.sha256 -notmatch '^[a-f0-9]{64}$' -or $source.bytes -lt 0) { throw 'Metadata source identity missing.' } }
        $metadataCases[$proof.case] = $true
      }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-metadata-window-*" | wc -l').Trim() -ne '0') { throw 'Metadata DATA fixtures were not removed.' }
      $facts.policyMetadataDataTests = 1
      $facts.policyMetadataDataProofs = $metadataProofs

      $sparseOutput = ((& ssh @sshArguments 'ELYSIUM_POLICY_TEST_ROOT=/root/package-workspace-tests /tmp/package-backup-tests package_candidate_script_policy::sparse_memory_tests::sparse_archive_refuses_under_four_mib_data_limit --exact --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $sparseExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-sparse-policy-data-tests.txt", $sparseOutput, $utf8)
      $sparseProofs = [regex]::Matches($sparseOutput, 'sparse_policy_data_proof=(\{[^\r\n]*\})')
      if ($sparseExit -ne 0 -or $sparseOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $sparseProofs.Count -ne 1) { throw 'Original worker sparse DATA proof missing.' }
      $sparseProof = $sparseProofs[0].Groups[1].Value | ConvertFrom-Json
      if ($sparseProof.status -ne 'PASS' -or $sparseProof.scope -ne 'originalWorkerPolicySparseDataLimitOnly' -or $sparseProof.archiveSha256 -ne 'd141b59dd08f4ba99ffc783d5a5a544d2daf89ac662c59ddb6c0b863a214d4b5' -or $sparseProof.compressedBytes -ne 3223288 -or $sparseProof.decodedBytes -ne 30721536 -or $sparseProof.extendedHeaders -ne 60000 -or $sparseProof.sparseBlocks -ne 1260000 -or $sparseProof.logicalBytes -ne 1260000 -or $sparseProof.physicalBodyBytes -ne 0 -or $sparseProof.extraDataBytes -ne 4194304 -or $sparseProof.error -ne 'unsupportedScriptArchiveEntry' -or !$sparseProof.largeAllocationRefused -or !$sparseProof.originalWorkerPolicySnapshot -or !$sparseProof.sourceMetadataAndHashesUnchanged -or !$sparseProof.handlesUnchanged -or !$sparseProof.addressSpaceLimitUnchanged -or !$sparseProof.coreDisabled -or !$sparseProof.dataLimitRestoredAfterSnapshotAndSourceChecks -or $sparseProof.fixtureExecuted -or $sparseProof.physicalPeakMeasured -or $sparseProof.fullTransactionMemoryBudget -or $sparseProof.canExecute) { throw 'Original worker sparse DATA proof invalid.' }
      if ((Invoke-Guest 'find /root/package-workspace-tests -name "elysium-worker-policy-sparse-data-*" | wc -l').Trim() -ne '0') { throw 'Sparse DATA fixture was not removed.' }
      $facts.sparsePolicyDataTests = 1
      $facts.sparsePolicyDataProof = $sparseProof


      $profileEditorOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_profile::tests::publication_editor_rejects_other_original_bytes_and_keeps_escaped_values --exact --test-threads=1' 2>&1) -join "`n").Trim()
      $profileEditorExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-profile-publication-editor-tests.txt", $profileEditorOutput, $utf8)
      if ($profileEditorExit -ne 0 -or $profileEditorOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $profileEditorOutput -notmatch 'publication_editor_rejects_other_original_bytes_and_keeps_escaped_values \.\.\. ok') { throw 'Original-byte-bound publication editor invalid.' }
      $facts.profilePublicationOriginalBytesTests = 1
      $profileBytesOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_profile::byte_limit_tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $profileBytesExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/profile-byte-limit-tests.txt", $profileBytesOutput, $utf8)
      if ($profileBytesExit -ne 0 -or $profileBytesOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Profile encoding byte limit test incomplete.' }
      $profileBytesMatches = [regex]::Matches($profileBytesOutput, 'candidate_profile_byte_limit_proof=(\{[^\r\n]*\})')
      if ($profileBytesMatches.Count -ne 1) { throw 'Exactly one profile byte limit proof required.' }
      $profileBytesProof = $profileBytesMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($profileBytesProof.status -ne 'PASS' -or $profileBytesProof.scope -ne 'candidateProfileEncodingRequestOnly' -or $profileBytesProof.equivalentProfiles -ne 256 -or $profileBytesProof.maximumBytes -ne 65536 -or $profileBytesProof.validInputEscapedProfileBytes -le 65536 -or $profileBytesProof.legacyAllocationFailureSha256 -notmatch '^[a-f0-9]{64}$' -or $profileBytesProof.physicalMemoryBoundMeasured -or $profileBytesProof.fullTransactionMemoryBudget -or $profileBytesProof.canExecute) { throw 'Profile encoding limit scope differs.' }
      foreach ($field in @('exactMaximumAccepted', 'oneByteOverRefused', 'escapedBytesCounted', 'validInputEscapedProfileRefused', 'opaqueOriginalHashPreserved', 'legacyUnboundedEncoderAborted', 'boundedEncoderRefusedBeforeLargeOutput', 'coreDisabled', 'oversizedValueIsEncodingComponentSample')) { if ($profileBytesProof.$field -ne $true) { throw "Profile encoding proof missing: $field" } }
      if ($profileBytesProof.child.sourceBytes -ne 4194304 -or $profileBytesProof.child.extraAddressSpace -ne 1048576 -or $profileBytesProof.child.maximumRequestedCapacity -gt 65536 -or $profileBytesProof.child.retainedOutputBytes -gt 65536 -or $profileBytesProof.child.sourceUnchanged -ne $true -or $profileBytesProof.child.controlledLimitError -ne $true -or $profileBytesProof.child.completeOversizedOutputAllocated) { throw 'Profile encoding child proof not bound.' }
      $facts.profileByteLimitTests = 1
      $facts.profileByteLimitProof = $profileBytesProof
      $entryBytesOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_entry::byte_limit_tests:: --test-threads=1 --nocapture' 2>&1) -join "`n").Trim()
      $entryBytesExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/entry-byte-limit-tests.txt", $entryBytesOutput, $utf8)
      if ($entryBytesExit -ne 0 -or $entryBytesOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;') { throw 'Entry encoding byte limit test incomplete.' }
      $entryBytesMatches = [regex]::Matches($entryBytesOutput, 'candidate_entry_byte_limit_proof=(\{[^\r\n]*\})')
      if ($entryBytesMatches.Count -ne 1) { throw 'Exactly one entry byte limit proof required.' }
      $entryBytesProof = $entryBytesMatches[0].Groups[1].Value | ConvertFrom-Json
      if ($entryBytesProof.status -ne 'PASS' -or $entryBytesProof.scope -ne 'candidateEntryEncodingCaptureSizedDiagnosticsOnly' -or $entryBytesProof.equivalentReports -ne 256 -or $entryBytesProof.maximumEncodedBytes -ne 65535 -or $entryBytesProof.originalCaptureLimitBytes -ne 65536 -or $entryBytesProof.captureSizedDiagnosticBytes -ne 65000 -or $entryBytesProof.legacyExpandedBytes -le 65535 -or $entryBytesProof.legacyAllocationFailureSha256 -notmatch '^[a-f0-9]{64}$' -or $entryBytesProof.completeProducerSemanticsProven -or $entryBytesProof.physicalMemoryBoundMeasured -or $entryBytesProof.fullTransactionMemoryBudget -or $entryBytesProof.canExecute) { throw 'Entry encoding limit scope differs.' }
      foreach ($field in @('strictMaximumAccepted', 'exactParentLimitRefused', 'escapedBytesCounted', 'legacyUnboundedEncoderAborted', 'boundedEncoderReturnedControlledRefusal', 'originalValueUnchanged', 'coreDisabled')) { if ($entryBytesProof.$field -ne $true) { throw "Entry encoding proof missing: $field" } }
      if ($entryBytesProof.child.rawCapturedDiagnosticBytes -ne 65000 -or $entryBytesProof.child.extraAddressSpace -ne 262144 -or $entryBytesProof.child.maximumRequestedCapacity -gt 65535 -or $entryBytesProof.child.retainedOutputBytes -gt $entryBytesProof.child.maximumRequestedCapacity -or $entryBytesProof.child.sourceValueSha256 -notmatch '^[a-f0-9]{64}$' -or $entryBytesProof.child.sourceUnchanged -ne $true -or $entryBytesProof.child.controlledLimitError -ne $true -or $entryBytesProof.child.completeOversizedOutputAllocated) { throw 'Entry encoding child proof not bound.' }
      $facts.entryByteLimitTests = 1
      $facts.entryByteLimitProof = $entryBytesProof
      $identityBorrowOutput = ((& ssh @sshArguments '/tmp/package-backup-tests package_inventory::tests::compact_identity_fields_borrow_the_validated_original_text --exact --test-threads=1' 2>&1) -join "`n").Trim()
      $identityBorrowExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/package-borrowed-identity-tests.txt", $identityBorrowOutput, $utf8)
      if ($identityBorrowExit -ne 0 -or $identityBorrowOutput -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;' -or $identityBorrowOutput -notmatch 'compact_identity_fields_borrow_the_validated_original_text \.\.\. ok') { throw 'Original validated-text identity projection invalid.' }
      $facts.borrowedPackageIdentityTests = 1

      $facts.packageWorkerScriptPolicyTests = 21
        $facts.packageMwan3RelocationTests = 2
        $facts.packageInitAliasTests = 3
        $facts.packageInstalledInitTests = 5
        $facts.packageInitTargetTests = 3
        $facts.packageScriptCatalogTests = 1

    }
    if (!$ValidateConfiguredLaunch) {
    $probe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-coordinator-probe'
    $facts.coordinatorProbeSha256 = (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
    Send-GuestFile $probe '/root/package-coordinator-probe-bin'
    if ((Invoke-Guest 'sha256sum /root/package-coordinator-probe-bin | cut -d" " -f1') -ne $facts.coordinatorProbeSha256) { throw 'Coordinator probe upload mismatch.' }
    $null = Invoke-Guest 'chmod 700 /root/package-coordinator-probe-bin'
    }
    $coordinatorReport = Invoke-Guest '/root/package-coordinator-probe-bin verify /root/package-coordinator-probe /root/package-installed-probe'
    [IO.File]::WriteAllText("$evidence/coordinator-probe.json",$coordinatorReport,$utf8)
    $report = $coordinatorReport | ConvertFrom-Json
    if ($report.status -ne 'PASS' -or @($report.checks).Count -ne 20 -or $report.journalBoundBackup -ne $true -or $report.packageMutation -ne $false -or $report.processCrashOnly -ne $true -or $report.canExecute -ne $false) { throw 'Coordinator evidence invalid.' }
    $facts.coordinatorChecks = @($report.checks).Count
    $preparationReport = Invoke-Guest '/root/package-coordinator-probe-bin prepare /root/package-preparation /root/package-installed-probe'
    [IO.File]::WriteAllText("$evidence/package-preparation.json", $preparationReport, $utf8)
    $report = $preparationReport | ConvertFrom-Json
    if ($report.status -ne 'PASS' -or @($report.checks).Count -ne 12 -or $report.canExecute -ne $false -or $report.packageMutation -ne $false -or $report.fixtureWorldRestored -ne $true) { throw 'Preparation evidence invalid.' }
    $facts.packagePreparation = $report
    $null = Invoke-Guest '/root/package-coordinator-probe-bin seed-startup /root/package-startup /root/package-installed-probe'
    $startupScript = @'
#!/bin/sh
ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/tmp/package-review/admin.json ELYSIUMD_PACKAGE_JOURNAL_ROOT=/root/package-startup ELYSIUMD_BIND=127.0.0.1:19083 /tmp/package-review/elysiumd > /tmp/package-startup-server.log 2>&1 < /dev/null &
echo $! > /tmp/package-startup-server.pid
'@
    [IO.File]::WriteAllText("$evidence/startup-server.sh", ($startupScript.Replace("`r",'') + "`n"), $utf8)
    Send-GuestFile "$evidence/startup-server.sh" '/tmp/package-startup-server.sh'
    $null = Invoke-Guest 'sh /tmp/package-startup-server.sh'
    Start-Sleep -Seconds 1
    Assert-Status (Invoke-Http -Label 'recovery-unauthenticated' -Port 19083 -Path '/api/v1/ecosystem/recovery') 401 'Recovery requires login'
    $recoveryLogin = Invoke-Http -Label 'recovery-login' -Port 19083 -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
    Assert-Status $recoveryLogin 200 'Recovery login'
    $recoveryStatus = Invoke-Http -Label 'recovery-startup-status' -Port 19083 -Path '/api/v1/ecosystem/recovery' -Cookie $recoveryLogin.Cookie
    Assert-Status $recoveryStatus 200 'Startup recovery status'
    if ($recoveryStatus.Body.status -ne 'recoveryRequired' -or $recoveryStatus.Body.transactions -ne 2 -or $recoveryStatus.Body.cancelled -ne 1 -or $recoveryStatus.Body.recoveryRequired -ne 1 -or $recoveryStatus.Body.incomplete -ne 0 -or $recoveryStatus.Body.canExecute -ne $false) { throw 'Startup recovery state invalid.' }
    [IO.File]::WriteAllText("$evidence/package-recovery-startup.json", $recoveryStatus.Json, $utf8)
    $facts.packageRecoveryStartup = $recoveryStatus.Body
    $historyBefore = Invoke-Guest 'find /root/package-startup -type f -exec sha256sum {} \; | sort'
    Assert-Status (Invoke-Http -Label 'recovery-refuse-post' -Port 19083 -Path '/api/v1/ecosystem/recovery' -Method POST -Body '{}' -Cookie $recoveryLogin.Cookie -Csrf $recoveryLogin.Body.csrfToken) 405 'Recovery is read only'
    $null = Invoke-Guest '/root/package-coordinator-probe-bin locked /root/package-startup /root/package-installed-probe; test $? -eq 77'
    $null = Invoke-Guest 'kill $(cat /tmp/package-startup-server.pid); sleep 1; sh /tmp/package-startup-server.sh'
    Start-Sleep -Seconds 1
    $recoveryLogin = Invoke-Http -Label 'recovery-restart-login' -Port 19083 -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
    Assert-Status $recoveryLogin 200 'Recovery restart login'
    $recoveryStatus = Invoke-Http -Label 'recovery-idempotent-restart' -Port 19083 -Path '/api/v1/ecosystem/recovery' -Cookie $recoveryLogin.Cookie
    Assert-Status $recoveryStatus 200 'Recovery restart status'
    if ($recoveryStatus.Body.recoveryRequired -ne 1 -or $recoveryStatus.Body.cancelled -ne 1 -or (Invoke-Guest 'find /root/package-startup -type f -exec sha256sum {} \; | sort') -ne $historyBefore) { throw 'Startup replay altered terminal history.' }
    [IO.File]::WriteAllText("$evidence/package-recovery-restart.json", $recoveryStatus.Json, $utf8)
    $contract = (& node (Join-Path $projectRoot 'tests/Validate-PackageRecovery.mjs') $evidence) -join "`n"
    if ($LASTEXITCODE -ne 0) { throw 'Recovery response violates public contract.' }
    $facts.packageRecoveryContract = $contract | ConvertFrom-Json
    # This suite needs a live default session even after long memory tests.
    # Use the original login flow; product idle/absolute limits stay unchanged.
    $authorizationDefaultLogin = Invoke-Http -Label 'package-authorization-default-login' -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
    Assert-Status $authorizationDefaultLogin 200 'Default authorization login'
    if (!$authorizationDefaultLogin.Cookie -or !$authorizationDefaultLogin.Body.csrfToken) { throw 'Default authorization login returned no session.' }
    $sessionCookie = $authorizationDefaultLogin.Cookie
    $csrf = $authorizationDefaultLogin.Body.csrfToken
    $facts.defaultSessionReauthenticatedForAuthorization = $true
    $facts.packageAuthorization = Invoke-PackageAuthorizationGate -EvidenceDirectory $evidence -ProjectRoot $projectRoot -DefaultCookie $sessionCookie
    if (!$ValidateConfiguredLaunch) {
    $facts.packageOperationHistoryBeforeReboot = Invoke-PackageOperationHistoryGate -Phase beforeReboot -EvidenceDirectory $evidence -ProjectRoot $projectRoot
    }
    if($ValidateReviewedExecution){
      $device=Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-reviewed ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
      if($device -notmatch '^vd[a-z]+$'){throw 'Reviewed execution disk identity differs'}
      $null=Invoke-Guest "mkdir -m 700 /root/package-reviewed-execution-tests; mount -t ext4 -o nosuid,nodev,noexec /dev/$device /root/package-reviewed-execution-tests; chmod 700 /root/package-reviewed-execution-tests"
      $probe=Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-reviewed-execution-probe'
      Send-GuestFile $probe '/root/package-reviewed-execution-probe-bin'
      $hash=(Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
      if((Invoke-Guest 'sha256sum /root/package-reviewed-execution-probe-bin | cut -d" " -f1') -ne $hash){throw 'Reviewed execution probe differs'}
      $null=Invoke-Guest 'chmod 700 /root/package-reviewed-execution-probe-bin'
      $id=(Get-Content "$evidence/plan-review-initial.json" -Raw|ConvertFrom-Json).planId
      $text=Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-reviewed-execution-probe-bin execute-captured $id"
      [IO.File]::WriteAllText("$evidence/reviewed-execution.json",$text,$utf8)
      $proof=$text|ConvertFrom-Json
      if($proof.status -ne 'PASS' -or $proof.planId -ne $id -or $proof.actualSignedInstall -ne $true -or $proof.capturedRuntimeReused -ne $true -or $proof.sourceReplacedAfterCapture -ne $true -or $proof.liveInstall -ne $false -or $proof.canExecute -ne $false){throw 'Reviewed execution proof invalid'}
      $facts.reviewedExecution=$proof
      Assert-PackageTreeEffects $proof.worker 'install'
      Receive-GuestFile '/root/package-reviewed-execution-tests/refused.json' "$evidence/reviewed-execution-refused.json"
      $facts.dispatchPreparation=Invoke-PackageDispatchPreparationGate -Phase prepare -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $id
      if($ValidateDispatchedExecution -and $DispatchedFault -eq 'none'){
        $facts.dispatchedExecution=Invoke-PackageDispatchExecutionGate -Phase execute -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $id
      } elseif($ValidateDispatchedExecution){
        $facts.dispatchedInterruptionDeferredToNewKernel=$true
      }
    }
    $null = Invoke-Guest 'printf partial > /root/package-startup/unfinished'
    Assert-Status (Invoke-Http -Label 'recovery-corrupt-history' -Port 19083 -Path '/api/v1/ecosystem/recovery' -Cookie $recoveryLogin.Cookie) 503 'Unknown history fails closed'
    $null = Invoke-Guest 'kill $(cat /tmp/package-startup-server.pid); sleep 1'
    # The frozen base has no timeout applet. Bound only this test child and
    # preserve its real exit code before asserting refusal on the host.
    $refusalScript = @'
#!/bin/sh
ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/tmp/package-review/admin.json ELYSIUMD_PACKAGE_JOURNAL_ROOT="$1" ELYSIUMD_BIND=127.0.0.1:19083 /tmp/package-review/elysiumd &
service_pid=$!
(sleep 5; kill "$service_pid" 2>/dev/null) &
watchdog_pid=$!
wait "$service_pid"
result=$?
kill "$watchdog_pid" 2>/dev/null
wait "$watchdog_pid" 2>/dev/null
printf '\nexit=%s\n' "$result"
exit 0
'@
    [IO.File]::WriteAllText("$evidence/refused-startup.sh", ($refusalScript.Replace("`r",'') + "`n"), $utf8)
    Send-GuestFile "$evidence/refused-startup.sh" '/tmp/package-refused-startup.sh'
    foreach ($case in @(@{name='refused'; root='/root/package-startup'}, @{name='missing'; root='/root/package-startup-missing'})) {
      $refusal = Invoke-Guest "sh /tmp/package-refused-startup.sh $($case.root) 2>&1"
      [IO.File]::WriteAllText("$evidence/package-startup-$($case.name).log", $refusal, $utf8)
      if ($refusal -notmatch '(?m)^exit=2$') { throw "Startup $($case.name) did not exit 2: $refusal" }
    }
    $null = Invoke-Guest 'test ! -e /root/package-startup-missing'
    $facts.packageStartupGate = [ordered]@{ authenticationRequired=$true; exclusiveRoot=$true; restartIdempotent=$true; mutationRefused=$true; corruptHistory503=$true; corruptStartupRefused=$true; missingRootNotCreated=$true; canExecute=$false }
    foreach ($name in @('server')) {
      Receive-GuestFile "/tmp/package-startup-$name.log" "$evidence/package-startup-$name.log"
    }
  }
  if ($ValidateJournal) {
    $probe = Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-journal-probe'
    $facts.journalProbeSha256 = (Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
    Send-GuestFile $probe '/tmp/package-review/package-journal-probe'
    $guestProbeHash = Invoke-Guest 'sha256sum /tmp/package-review/package-journal-probe | cut -d" " -f1'
    if ($guestProbeHash -ne $facts.journalProbeSha256) { throw 'Journal probe upload mismatch.' }
    $preview = Get-Content -LiteralPath "$evidence/preflight-install.json" -Raw | ConvertFrom-Json
    $plan = [ordered]@{ action=$preview.intent.action; package=$preview.intent.package; beforeFingerprint=$preview.stateFingerprint; changes=@($preview.changes) }
    [IO.File]::WriteAllText("$evidence/journal-plan.json",($plan | ConvertTo-Json -Depth 8),$utf8)
    Send-GuestFile "$evidence/journal-plan.json" '/tmp/package-review/journal-plan.json'
    $null = Invoke-Guest 'chmod 700 /tmp/package-review/package-journal-probe'
    # /root lives on the disposable disk overlay, not the guest tmpfs. Child exits
    # simulate process interruption only, not a machine power loss or real APK run.
    $journalReport = Invoke-Guest '/tmp/package-review/package-journal-probe verify /root/package-journal-probe /tmp/package-review/journal-plan.json'
    [IO.File]::WriteAllText("$evidence/journal-probe.json",$journalReport,$utf8)
    $report = $journalReport | ConvertFrom-Json
    if ($report.status -ne 'PASS' -or @($report.checks).Count -ne 18 -or $report.planChanges -ne 23 -or $report.packageMutation -ne $false -or $report.automaticRollback -ne $false -or $report.processCrashOnly -ne $true) { throw 'Journal probe failed its evidence contract.' }
    $facts.journalChecks = @($report.checks).Count
  }
  # A second service has a real authenticated session without system.read.
  $null = Invoke-Guest 'sed ''s/"system.read"/"network.read"/g'' /tmp/package-review/admin.json > /tmp/package-review/network-reader.json; chmod 600 /tmp/package-review/network-reader.json; ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/tmp/package-review/network-reader.json ELYSIUMD_BIND=127.0.0.1:19081 /tmp/package-review/elysiumd > /tmp/package-review/restricted.log 2>&1 < /dev/null &'
  Start-Sleep -Seconds 1
  $restrictedLogin = Invoke-Http -Label 'restricted-login' -Port 19081 -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
  Assert-Status $restrictedLogin 200 'Restricted login'
  Assert-Status (Invoke-Http -Label 'missing-system-read' -Port 19081 -Cookie $restrictedLogin.Cookie) 403 'Missing capability'
  if ($ValidatePreflight) { Assert-Status (Invoke-Http -Label 'preflight-missing-capability' -Path '/api/v1/ecosystem/preflight' -Method POST -Body '{"action":"install","package":"mwan3"}' -Port 19081 -Cookie $restrictedLogin.Cookie -Csrf $restrictedLogin.Body.csrfToken) 403 'Preflight capability' }

  # All malformed/OPKG cases live in a separate chroot inside the disposable guest.
  $null = Invoke-Guest 'set -e; mkdir -p /tmp/package-review/root/etc /tmp/package-review/root/lib/apk/db /tmp/package-review/root/usr/lib/opkg /tmp/package-review/root/dev; mount -o bind /dev /tmp/package-review/root/dev; test -c /tmp/package-review/root/dev/urandom; cp /etc/openwrt_release /tmp/package-review/root/etc/; cp /tmp/package-review/elysiumd /tmp/package-review/root/elysiumd; cp /tmp/package-review/admin.json /tmp/package-review/root/admin.json'
  $facts.fixtureRandomDevice = Invoke-Guest 'ls -l /tmp/package-review/root/dev/urandom'
  $null = Invoke-Guest 'ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/admin.json ELYSIUMD_BIND=127.0.0.1:19082 chroot /tmp/package-review/root /elysiumd > /tmp/package-review/fixture.log 2>&1 < /dev/null &'
  Start-Sleep -Seconds 1
  $fixtureLogin = Invoke-Http -Label 'fixture-login' -Port 19082 -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
  Assert-Status $fixtureLogin 200 'Fixture login'
  $fixtureCookie = $fixtureLogin.Cookie
  Assert-Status (Invoke-Http -Label 'missing-database' -Port 19082 -Cookie $fixtureCookie) 503 'Missing database'
  $fixtureFile = Join-Path $evidence 'database-fixture.txt'
  [IO.File]::WriteAllText($fixtureFile,"P:fixture`nV:1-r0`nA:all`no:feeds/base/fixture`nD:libc !old<2 so:libfoo.so.1=1`np:virtual=1`nF:etc/init.d`nR:fixture-service`nF:usr/bin`nR:private-command`n",$utf8)
  Send-GuestFile $fixtureFile '/tmp/package-review/root/lib/apk/db/installed'
  $apkFixture = Invoke-Http -Label 'apk-fixture' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $apkFixture 200 'APK fixture'
  if ($apkFixture.Body.packages[0].metadata.buildOrigin -ne 'feeds/base/fixture' -or $apkFixture.Body.packages[0].metadata.services.initScripts[0] -ne 'fixture-service' -or @($apkFixture.Body.packages[0].metadata.depends).Count -ne 3 -or $apkFixture.Json.Contains('private-command')) { throw 'APK metadata fixture failed.' }
  $null = Invoke-Guest 'mkdir -p /tmp/package-review/root/usr/lib/apk; ln -s /lib/apk/db /tmp/package-review/root/usr/lib/apk/db'
  Assert-Status (Invoke-Http -Label 'apk-alias' -Port 19082 -Cookie $fixtureCookie) 200 'Same database alias'
  $null = Invoke-Guest ': > /tmp/package-review/root/usr/lib/opkg/status'
  Assert-Status (Invoke-Http -Label 'ambiguous-databases' -Port 19082 -Cookie $fixtureCookie) 503 'Ambiguous databases'
  $null = Invoke-Guest 'rm /tmp/package-review/root/usr/lib/opkg/status; printf "bad database" > /tmp/package-review/root/lib/apk/db/installed'
  Assert-Status (Invoke-Http -Label 'corrupt-database' -Port 19082 -Cookie $fixtureCookie) 503 'Corrupt database'
  $null = Invoke-Guest ': > /tmp/package-review/root/lib/apk/db/installed'
  $empty = Invoke-Http -Label 'empty-database' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $empty 200 'Empty database'
  if (@($empty.Body.packages).Count -ne 0) { throw 'Empty database did not return zero.' }
  $null = Invoke-Guest 'rm /tmp/package-review/root/lib/apk/db/installed'
  [IO.File]::WriteAllText($fixtureFile,"Package: held-package`nVersion: 1.2-r3`nArchitecture: all`nStatus: install hold installed`nSource: https://user:secret@private/path`nDepends: libc, foo (>= 2) | bar`nPre-Depends: base (= 1)`nProvides: virtual`n`nPackage: removed-package`nStatus: deinstall ok config-files`n",$utf8)
  Send-GuestFile $fixtureFile '/tmp/package-review/root/usr/lib/opkg/status'
  $opkg = Invoke-Http -Label 'opkg-fixture' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $opkg 200 'OPKG fixture'
  if ($opkg.Body.packageManager -ne 'opkg' -or @($opkg.Body.packages).Count -ne 1 -or $opkg.Body.packages[0].name -ne 'held-package') { throw 'OPKG state filtering failed.' }
  if ($opkg.Body.packages[0].metadata.services.status -ne 'unavailable' -or $null -ne $opkg.Body.packages[0].metadata.buildOrigin -or $opkg.Json.Contains('secret') -or $opkg.Body.packages[0].metadata.depends[1] -ne 'foo (>= 2) | bar') { throw 'OPKG metadata fixture failed.' }
  $null = Invoke-Guest 'mkdir -p /tmp/package-review/root/usr/lib/opkg/info; printf "/etc/init.d/held-service\n/usr/bin/private-command\n" > /tmp/package-review/root/usr/lib/opkg/info/held-package.list'
  $opkgOwned = Invoke-Http -Label 'opkg-owned-service' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $opkgOwned 200 'OPKG service ownership'
  if ($opkgOwned.Body.packages[0].metadata.services.status -ne 'known' -or $opkgOwned.Body.packages[0].metadata.services.initScripts[0] -ne 'held-service' -or $opkgOwned.Json.Contains('private-command')) { throw 'OPKG ownership failed.' }
  $null = Invoke-Guest ': > /tmp/package-review/root/usr/lib/opkg/info/held-package.list'
  $opkgEmpty = Invoke-Http -Label 'opkg-empty-file-list' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $opkgEmpty 200 'OPKG empty ownership'
  if ($opkgEmpty.Body.packages[0].metadata.services.status -ne 'known' -or @($opkgEmpty.Body.packages[0].metadata.services.initScripts).Count -ne 0) { throw 'OPKG empty ownership failed.' }
  $null = Invoke-Guest 'rm /tmp/package-review/root/usr/lib/opkg/info/held-package.list; ln -s /admin.json /tmp/package-review/root/usr/lib/opkg/info/held-package.list'
  $opkgSymlink = Invoke-Http -Label 'opkg-symlink-file-list' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $opkgSymlink 200 'OPKG unsafe ownership file'
  if ($opkgSymlink.Body.packages[0].metadata.services.status -ne 'unavailable') { throw 'OPKG list symlink must not be read.' }
  $null = Invoke-Guest 'rm /tmp/package-review/root/usr/lib/opkg/info/held-package.list; mkfifo /tmp/package-review/root/usr/lib/opkg/info/held-package.list'
  $opkgFifo = Invoke-Http -Label 'opkg-fifo-file-list' -Port 19082 -Cookie $fixtureCookie
  Assert-Status $opkgFifo 200 'OPKG non-regular ownership file'
  if ($opkgFifo.Body.packages[0].metadata.services.status -ne 'unavailable') { throw 'OPKG FIFO must be unavailable.' }
  [IO.File]::WriteAllText("$evidence/opkg-fixture.json",$opkg.Json,$utf8)
  $facts.opkgCoverage = 'Synthetic status file under isolated chroot; not an OPKG distribution certification'
  [IO.File]::WriteAllText($fixtureFile,"Package: partial-package`nVersion: 1`nArchitecture: all`nStatus: install ok unpacked`n",$utf8)
  Send-GuestFile $fixtureFile '/tmp/package-review/root/usr/lib/opkg/status'
  Assert-Status (Invoke-Http -Label 'opkg-unpacked' -Port 19082 -Cookie $fixtureCookie) 503 'Incomplete OPKG installation'
  Assert-Status (Invoke-Http -Label 'logout' -Path '/api/v1/auth/logout' -Method POST -Body '{}' -Cookie $sessionCookie -Csrf $csrf) 200 'Logout'
  Assert-Status (Invoke-Http -Label 'revoked-session' -Cookie $sessionCookie) 401 'Revoked session'
  if ($ValidateWorkloadLimits) {
    $limitsDevice=Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-limits ] && [ "$(cat "$disk/size")" = 1572864 ] && basename "$disk"; done; true'
    if($limitsDevice -notmatch '^vd[a-z]+$'){throw 'Resource limit evidence disk identity missing'}
    $null=Invoke-Guest "mkdir -m 700 /root/package-workload-limit-tests && mount -t ext4 -o nosuid,nodev,noexec /dev/$limitsDevice /root/package-workload-limit-tests && chmod 700 /root/package-workload-limit-tests"
    $runtimeHeap=((& ssh @sshArguments '/tmp/package-backup-tests package_candidate_runtime::tests::runtime_heap_refusal_returns_without_aborting_or_leaking_handles --exact --nocapture --test-threads=1' 2>&1) -join "`n").Trim()
    $runtimeHeapExit=$LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/runtime-heap-refusal-tests.txt",$runtimeHeap,$utf8)
    $runtimeHeapProof=[regex]::Matches($runtimeHeap,'runtime_heap_refusal_proof=(\{[^\r\n]*\})')
    if($runtimeHeapExit -ne 0 -or $runtimeHeapProof.Count -ne 1 -or $runtimeHeap -notmatch 'test result: ok\. 1 passed; 0 failed;'){throw 'Runtime heap refusal subprocess incomplete'}
    $runtimeHeapProof=$runtimeHeapProof[0].Groups[1].Value|ConvertFrom-Json
    if($runtimeHeapProof.status -ne 'PASS' -or $runtimeHeapProof.sourceBytes -ne 8388608 -or $runtimeHeapProof.extraAddressSpace -ne 4194304 -or $runtimeHeapProof.errno -ne 12 -or $runtimeHeapProof.originalRuntimeCapture -ne $true -or $runtimeHeapProof.processSurvived -ne $true -or $runtimeHeapProof.handlesUnchanged -ne $true -or $runtimeHeapProof.coreDisabled -ne $true -or $runtimeHeapProof.fullTransactionMemoryBudget -ne $false){throw 'Runtime heap refusal evidence invalid'}
    $facts.runtimeHeapRefusal=$runtimeHeapProof
    $preparationUnits=((& ssh @sshArguments '/tmp/package-backup-tests package_workload::memory::preparation::tests --test-threads=1' 2>&1) -join "`n").Trim()
    $preparationUnitsExit=$LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/package-preparation-memory-tests.txt",$preparationUnits,$utf8)
    if($preparationUnitsExit -ne 0 -or $preparationUnits -notmatch 'test result: ok\. 16 passed; 0 failed; 0 ignored;' -or !$preparationUnits.Contains('reused_backup_admission_checks_each_file_and_current_limits') -or !$preparationUnits.Contains('native_snapshot_admits_metadata_before_collection_and_rechecks_held_limits') -or !$preparationUnits.Contains('streamed_source_costs_allow_empty_hooks_and_do_not_reserve_a_heap_copy') -or !$preparationUnits.Contains('runtime_source_admits_known_layers_before_sealing_without_changing_shared_streams') -or !$preparationUnits.Contains('inputs_source_reuses_held_ancestor_observation_and_admits_known_pages_per_file') -or !$preparationUnits.Contains('streamed_source_snapshot_refuses_ancestor_and_rechecks_only_remaining_floor')){throw "Preparation memory coverage incomplete: $preparationUnits"}
    $memoryUnits=((& ssh @sshArguments '/tmp/package-backup-tests package_workload::memory::tests --test-threads=1' 2>&1) -join "`n").Trim()
    $memoryUnitsExit=$LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/package-memory-admission-tests.txt",$memoryUnits,$utf8)
    if($memoryUnitsExit -ne 0 -or $memoryUnits -notmatch 'test result: ok\. 4 passed; 0 failed; 0 ignored;'){throw "Memory headroom tests incomplete: $memoryUnits"}
    $limitsId=(Get-Content "$evidence/reviewed-preparation.json" -Raw|ConvertFrom-Json).planId
    # Supplemental storage observations must not replace the resource action's
    # original exit status or failure output on the minimal guest image.
    try {
      $storageBefore = Invoke-Guest 'df -Pk / /root/package-workload-limit-tests'
      [IO.File]::WriteAllText("$evidence/resource-limits-storage-before.txt", $storageBefore, $utf8)
    } catch { [IO.File]::WriteAllText("$evidence/resource-limits-storage-before-error.txt", ($_ | Out-String), $utf8) }
    $limitsText=((& ssh @sshArguments "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-reviewed-execution-probe-bin resource-limits $limitsId" 2>&1) -join "`n").Trim()
    $limitsExit=$LASTEXITCODE
    [IO.File]::WriteAllText("$evidence/resource-limits-seed.txt",$limitsText,$utf8)
    try {
      $storageAfter = Invoke-Guest 'df -Pk / /root/package-workload-limit-tests && sync'
      [IO.File]::WriteAllText("$evidence/resource-limits-storage-after.txt", $storageAfter, $utf8)
    } catch { [IO.File]::WriteAllText("$evidence/resource-limits-storage-after-error.txt", ($_ | Out-String), $utf8) }
    foreach($name in @('progress.jsonl','proof.json','backup-manifest.json','preparation-runtime-memory.json','preparation-runtime-memory-observed.json','service-preparation-memory.json','service-preparation-memory-observed.json','service-preparation-backup-manifest.json')){
      try{Receive-GuestFile "/root/package-workload-limit-tests/$name" "$evidence/resource-limits-$name"}catch{[IO.File]::WriteAllText("$evidence/resource-limits-$name-download-error.txt",($_|Out-String),$utf8)}
    }
    if($limitsExit -ne 0){throw "Original resource limit validation failed: $limitsText"}
    $limitsProof=Get-Content "$evidence/resource-limits-proof.json" -Raw|ConvertFrom-Json
    if($limitsProof.status -ne 'PASS' -or $limitsProof.scope -ne 'reviewedOriginalResourceLimitAdmissionOnly' -or $limitsProof.planId -ne $limitsId -or $limitsProof.canExecute -ne $false -or $limitsProof.packageMutation -ne $false -or $limitsProof.checks.controls.Count -ne 8 -or $limitsProof.checks.payloadSignal -ne 9 -or $limitsProof.checks.policyStillChangedAfterStop -ne $true){throw 'Invalid original resource limit proof'}
    $servicePreparation=$limitsProof.servicePreparationMemory
    if($servicePreparation.status -ne 'PASS' -or $servicePreparation.scope -ne 'originalServicePreApplyingMemoryRefusalOnly' -or $servicePreparation.planId -ne $limitsId -or $servicePreparation.errno -ne 12 -or $servicePreparation.cancelledRecord.state -ne 'cancelled' -or $servicePreparation.noApplyingHistory -ne $true -or $servicePreparation.originalPreparedUnmodified -ne $true -or $servicePreparation.poisonedLiveServiceRejected -ne $true -or $servicePreparation.nativeLockReleased -ne $true -or $servicePreparation.roleLocksReleased -ne $true -or $servicePreparation.workspacesUnmounted -ne $true -or $servicePreparation.noBackingLoops -ne $true -or $servicePreparation.explicitUnownedCancellation -ne $true -or $servicePreparation.reconstructionRejected -ne $true -or $servicePreparation.replayRejected -ne $true -or $servicePreparation.productLimitsModified -ne $false -or $servicePreparation.packageMutation -ne $false -or $servicePreparation.canExecute -ne $false){throw 'Original Service preparation memory refusal or cancellation evidence invalid'}
    foreach($generation in @('001','002','003')){Receive-GuestFile "/root/package-workload-limit-tests/source-failure/journal/$limitsId/$generation.json" "$evidence/service-preparation-$generation.json"}
    Receive-GuestFile "/root/package-workload-limit-tests/source-failure/config/workspace-service.json" "$evidence/service-preparation-config.json"
    $preparationMemory=$limitsProof.preparationMemory
    if($preparationMemory.status -ne 'PASS' -or $preparationMemory.scope -ne 'preApplyingOriginalRuntimeMemoryOnly' -or $preparationMemory.planId -ne $limitsId -or $preparationMemory.parentMemoryMax -ne 134217728 -or $preparationMemory.leafMemoryMax -ne 'max' -or $preparationMemory.pressureBytes -ne 67108864 -or $preparationMemory.observedCurrentBytes -lt 67108864 -or ($preparationMemory.parentMemoryMax-$preparationMemory.observedCurrentBytes) -ge $preparationMemory.requiredFutureBytes -or $preparationMemory.refused.captured -ne $false -or $preparationMemory.refused.errno -ne 12 -or $preparationMemory.accepted.captured -ne $true -or $preparationMemory.originalPreparedUnmodified -ne $true -or $preparationMemory.applyingNotCreated -ne $true -or $preparationMemory.pressureExitedAndReaped -ne $true -or $preparationMemory.temporaryGroupsRemoved -ne $true -or $preparationMemory.productLimitsModified -ne $false -or $preparationMemory.canExecute -ne $false){throw 'Preparing-process original runtime memory admission evidence missing'}
    $memory=$limitsProof.checks.memoryAdmission
    if($memory.status -ne 'PASS' -or $memory.scope -ne 'actualOriginalRunMemoryPressureAdmissionOnly' -or $memory.pressureBytes -ne 201326592 -or $memory.observedCurrentBytes -lt $memory.pressureBytes -or $memory.requiredFutureBytes -ne 397410304 -or $memory.parentMemoryMax -ne '536870912' -or $memory.payloadMemoryMax -ne '268435456' -or $memory.limitsModified -ne $false -or $memory.configureErrno -ne 12 -or $memory.forwardErrno -ne 12 -or $memory.lateDirectErrno -ne 12 -or $memory.lateForwardErrno -ne 12 -or $memory.actualInheritedWorker.refusalErrno -ne 12 -or $memory.actualInheritedWorker.identityStillValid -ne $true -or $memory.stopObserverForwardable -ne $true -or $memory.sideEffectAbsent -ne $true -or $memory.originalJournalUnmodified -ne $true -or $memory.pressureProcessExitedAndReaped -ne $true -or $memory.releasedHeadroomReadmittedWithoutExecution -ne $true -or $memory.ancestor.configureErrno -ne 12 -or $memory.ancestor.forwardErrno -ne 12 -or $memory.ancestor.lateForwardErrno -ne 12 -or $memory.ancestor.originalLimitRestored -ne $true -or $memory.canExecute -ne $false -or $limitsProof.checks.memoryPressureAtStopBytes -lt 201326592 -or $limitsProof.checks.memoryPressureKilledAndReaped -ne $true){throw 'Original memory pressure admission or independent cleanup proof missing'}
    foreach($generation in @('001','002','003','004')){Receive-GuestFile "/root/package-workload-limit-tests/accepted/journal/$limitsId/$generation.json" "$evidence/resource-limits-$generation.json"}
    $facts.workloadLimitAdmission=$limitsProof
    $null=Invoke-Guest 'sync; umount /root/package-workload-limit-tests'
  }
  if ($ValidateJournal) {
    $null = Invoke-Guest 'cp /tmp/package-review/package-journal-probe /root/package-journal-probe-bin; cp /tmp/package-review/journal-plan.json /root/package-journal-plan.json; chmod 700 /root/package-journal-probe-bin; /root/package-journal-probe-bin seed-reboot /root/package-journal-reboot /root/package-journal-plan.json'
    $facts.bootIdBefore = Invoke-Guest 'cat /proc/sys/kernel/random/boot_id'
    & ssh @sshArguments 'reboot' 2>$null
    $rebooted = $false
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
      if ($process.HasExited) { throw 'QEMU exited instead of rebooting.' }
      Start-Sleep -Milliseconds 500
      $bootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
      if ($LASTEXITCODE -eq 0 -and $bootId -match '^[0-9a-f-]{36}$' -and $bootId -ne $facts.bootIdBefore) { $rebooted = $true; break }
    }
    if (!$rebooted) { throw 'Guest reboot not observed before deadline.' }
    $facts.bootIdAfter = $bootId
    if ($BackupTestBinaryPath) {
      $serviceDevice = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-service ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
      if ($serviceDevice -notmatch '^vd[a-z]+$') { throw 'Service disk missing after reboot.' }
      $null = Invoke-Guest "mount -t ext4 -o nosuid,nodev,noexec /dev/$serviceDevice /root/package-service-tests"
      $serviceReopenMode = if ($ValidateConfiguredLaunch -and !$ValidateConfiguredRuntimeRefusal) { 'reopen-owned' } else { 'reopen' }
      $serviceReopen = ((& ssh @sshArguments "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-service-probe $serviceReopenMode" 2>&1) -join "`n").Trim()
      $serviceExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/service-reopen.json", $serviceReopen, $utf8)
      if ($serviceExit -ne 0) { throw "Configured service reboot recovery failed: $serviceReopen" }
      $facts.serviceReopen = $serviceReopen | ConvertFrom-Json
      $serviceReopenScope = if ($ValidateConfiguredRuntimeRefusal) { 'configuredRuntimeRefusalReopenOnly' } elseif ($ValidateConfiguredLaunch) { 'configuredOwnedExternalJournalRecoveryOnly' } else { 'configuredExternalJournalPrivateRecoveryOnly' }
      if ($facts.serviceReopen.status -ne 'PASS' -or $facts.serviceReopen.scope -ne $serviceReopenScope -or $facts.serviceReopen.canExecute -ne $false -or $facts.serviceReopen.transactionFinalized -ne $false) { throw 'Invalid configured reboot proof.' }
      $reopenChecks = if ($ValidateConfiguredRuntimeInodeRefusal) { @('newKernel','originalConfigurationReopened','externalJournalLockRetained','openDoesNotReconcile','recoveryRequiredRetainedAfterReboot','failedCandidatePreservedReadonly','fullCandidateBaselineRetained','retainedHookBodiesVerified','jointBindingVerified','fullTreeReadback','noImageJournal','repeatRefusedWithoutReset','recoveryRequiredRetained','loopsDetached','packageStateUnchanged') } elseif ($ValidateConfiguredRuntimeRefusal) { @('newKernel','originalConfigurationReopened','externalJournalLockRetained','openDoesNotReconcile','preparedCancelled','originalBackupVerified','originalServiceBindingVerified','recoveryForCancelledRefused','cancelledRetained','noReconstructionCreated','loopsDetached','packageStateUnchanged') } else { @('newKernel','originalConfigurationReopened','externalJournalLockRetained','openDoesNotReconcile','applyingReconciled','jointBindingVerified','fullTreeReadback','noImageJournal','repeatRefusedWithoutReset','recoveryRequiredRetained','loopsDetached','packageStateUnchanged') }
      foreach ($field in $reopenChecks) { if ($facts.serviceReopen.checks.$field -ne $true) { throw "Configured reboot proof missing $field" } }
      if ($ValidateConfiguredRuntimeInodeRefusal) {
        $retained = $facts.serviceReopen.retainedCandidate
        if ($retained.readonly -ne $true -or $retained.writeRejected -ne $true -or $retained.writeErrno -ne 30 -or $retained.recordState -ne 'recoveryRequired' -or $retained.tree.manifestSha256 -ne $facts.serviceSeed.candidate.observation.manifestSha256 -or $retained.tree.planSha256 -ne $facts.serviceSeed.planSha256 -or $retained.nativeSha256 -ne $facts.serviceSeed.nativeSha256 -or $retained.sourceHooks -ne 13 -or $retained.hookMarkersAbsent -ne $true -or $retained.candidateReportsAbsent -ne $true -or $retained.workload.runId -ne $facts.serviceSeed.record.workload.runId) { throw 'Refused runtime candidate was not retained readonly with its original full baseline after reboot.' }
      }
      if ($ConfiguredHookFault -in @('memoryOom','nativeTimeout','outputLimit','traceOutput','sigsys')) {
        $retained = $facts.serviceReopen.retainedCandidate
        foreach ($field in @('failedCandidatePreservedReadonly','failedCandidateTreeRetained')) { if ($facts.serviceReopen.checks.$field -ne $true) { throw "Interrupted hook reboot proof missing $field" } }
        if ($retained.readonly -ne $true -or $retained.writeRejected -ne $true -or $retained.writeErrno -ne 30 -or $retained.recordState -ne 'recoveryRequired' -or $retained.tree.manifestSha256 -ne $facts.serviceSeed.candidate.tree.manifestSha256 -or $retained.tree.planSha256 -ne $facts.serviceSeed.planSha256 -or $retained.sourceHookSha256 -ne $facts.serviceSeed.candidate.sourceHookSha256 -or $retained.markerVerified -ne $true -or $retained.serviceBinaryDamaged -ne $true -or $retained.candidateReportsAbsent -ne $true -or $retained.workload.runId -ne $facts.serviceSeed.record.workload.runId) { throw 'Interrupted hook candidate was not preserved readonly with its actual failed tree after reboot.' }
      }
      if ($ConfiguredHookFault -eq 'traceOutput') {
        Receive-GuestFile '/root/package-service-tests/trace-refusal-reopen.json' "$evidence/trace-refusal-reopen.json"
        $traceReopen = Get-Content "$evidence/trace-refusal-reopen.json" -Raw | ConvertFrom-Json
        if ($facts.serviceReopen.checks.persistedTraceRetained -ne $true -or $traceReopen.status -ne 'PASS' -or $traceReopen.scope -ne 'originalTraceRefusalPersistedOnly' -or $traceReopen.planSha256 -ne $facts.serviceSeed.planSha256 -or $traceReopen.configurationSha256 -ne $facts.serviceSeed.execution.configurationSha256 -or $traceReopen.originalBootId -ne $facts.serviceSeed.bootId -or $traceReopen.currentBootId -eq $traceReopen.originalBootId -or $traceReopen.phase -ne 'payloadStopped' -or $traceReopen.outcome.kind -ne 'io' -or $null -ne $traceReopen.outcome.errno -or $traceReopen.canExecute -ne $false) { throw 'New-kernel trace diagnostic lost original binding or failure state.' }
        foreach ($field in @('reason','code','pid','stop','events','tasks')) { if ($traceReopen.trace.$field -ne $facts.traceRefusalObserved.persistedTrace.$field) { throw "Persisted trace changed across reboot: $field" } }
        if ($traceReopen.stdoutSha256 -ne $facts.traceRefusalObserved.stdoutSha256 -or $traceReopen.stderrSha256 -ne $facts.traceRefusalObserved.stderrSha256 -or $traceReopen.workload.runId -ne $facts.serviceSeed.record.workload.runId) { throw 'Persisted trace streams or workload changed across reboot.' }
        $facts.traceRefusalReopened = $traceReopen
      }
      if ($ConfiguredHookFault -eq 'sigsys') {
        Receive-GuestFile '/root/package-service-tests/sigsys-termination-reopen.json' "$evidence/sigsys-termination-reopen.json"
        $sigsysReopen = Get-Content "$evidence/sigsys-termination-reopen.json" -Raw | ConvertFrom-Json
        if ($facts.serviceReopen.checks.persistedSigsysRetained -ne $true -or $sigsysReopen.status -ne 'PASS' -or $sigsysReopen.scope -ne 'originalSigsysTerminationPersistedOnly' -or $sigsysReopen.planSha256 -ne $facts.serviceSeed.planSha256 -or $sigsysReopen.configurationSha256 -ne $facts.serviceSeed.execution.configurationSha256 -or $sigsysReopen.originalBootId -ne $facts.serviceSeed.bootId -or $sigsysReopen.currentBootId -eq $sigsysReopen.originalBootId -or $sigsysReopen.phase -ne 'payloadStopped' -or $sigsysReopen.outcome.kind -ne 'io' -or $null -ne $sigsysReopen.outcome.errno -or $sigsysReopen.canExecute -ne $false) { throw 'New-kernel SIGSYS data lost original binding or failure state.' }
        foreach ($field in @('pid','terminalStatus','syscall','events','tasks','signal')) { if ($sigsysReopen.sigsys.$field -ne $facts.sigsysTerminationObserved.persistedSigsys.$field) { throw "Original SIGSYS data changed across reboot: $field" } }
        if ($sigsysReopen.stdoutSha256 -ne $facts.sigsysTerminationObserved.stdoutSha256 -or $sigsysReopen.stderrSha256 -ne $facts.sigsysTerminationObserved.stderrSha256 -or $sigsysReopen.workload.runId -ne $facts.serviceSeed.record.workload.runId) { throw 'Original SIGSYS streams or workload changed across reboot.' }
        $facts.sigsysTerminationReopened = $sigsysReopen
      }
      if ($ValidateConfiguredUpgrade -and $ConfiguredFault -ne 'none') {
        foreach ($field in @('failedCandidatePreservedReadonly','customConfigurationRecovered')) { if ($facts.serviceReopen.checks.$field -ne $true) { throw "Upgrade reboot proof missing $field" } }
        if ($facts.serviceReopen.retainedCandidate.readonly -ne $true -or $facts.serviceReopen.retainedCandidate.writeRejected -ne $true -or $facts.serviceReopen.retainedCandidate.tree.manifestSha256 -ne $facts.serviceSeed.candidate.tree.manifestSha256 -or (ConvertTo-Json -InputObject $facts.serviceReopen.retainedCandidate.states -Depth 4 -Compress) -ne (ConvertTo-Json -InputObject $facts.serviceSeed.candidate.states -Depth 4 -Compress)) { throw 'Failed upgrade candidate changed across reboot.' }
      }
      $null = Invoke-Guest 'sync; umount /root/package-service-tests'
    }
    $rebootReport = Invoke-Guest '/root/package-journal-probe-bin verify-reboot /root/package-journal-reboot /root/package-journal-plan.json'
    [IO.File]::WriteAllText("$evidence/journal-reboot.json",$rebootReport,$utf8)
    $report = $rebootReport | ConvertFrom-Json
    if ($report.status -ne 'PASS' -or $report.prepared -ne 'cancelled' -or $report.applying -ne 'recoveryRequired' -or $report.ownedApplyingBlocked -ne $true -or $report.packageMutation -ne $false) { throw 'Journal reboot recovery failed.' }
    $facts.journalRebootVerified = $true
    if ($ValidateArtifacts) {
      $backupReport = Invoke-Guest '/root/package-artifact-probe-bin restore-backup /root/package-artifact-probe/backup /root/package-artifact-probe/reboot-reconstructed /root/package-artifact-probe/backup-receipt.json'
      [IO.File]::WriteAllText("$evidence/backup-reboot.json",$backupReport,$utf8)
      $report = $backupReport | ConvertFrom-Json
      if ($report.status -ne 'PASS' -or $report.liveRestore -ne $false -or $report.receipt.manifestSha256 -ne $facts.packageBackup.manifestSha256) { throw 'Backup reconstruction after reboot failed.' }
      $facts.backupRebootVerified = $true
      $installedReport = Invoke-Guest '/root/package-installed-probe-bin restore /root/package-installed-probe'
      [IO.File]::WriteAllText("$evidence/installed-backup-reboot.json",$installedReport,$utf8)
      $report = $installedReport | ConvertFrom-Json
      if ($report.status -ne 'PASS' -or $report.liveRestore -ne $false -or $report.manifestSha256 -ne $facts.installedBackup.backup.manifestSha256 -or $report.oldFiles -ne $facts.installedBackup.scope.oldFiles) { throw 'Installed backup reboot reconstruction failed.' }
      if ($report.symlinks -ne $facts.installedBackup.linkBackup.symlinks -or $report.linkManifestSha256 -ne $facts.installedBackup.linkBackup.manifestSha256) { throw 'Symlink backup reboot reconstruction failed.' }
      if (!$report.extendedAttributesRestored) { throw 'Extended attributes reboot reconstruction failed.' }
      $facts.installedBackupRebootVerified = $true
      $coordinatorReport = Invoke-Guest '/root/package-coordinator-probe-bin verify-reboot /root/package-coordinator-probe /root/package-installed-probe'
      [IO.File]::WriteAllText("$evidence/coordinator-reboot.json",$coordinatorReport,$utf8)
      $report = $coordinatorReport | ConvertFrom-Json
      if ($report.status -ne 'PASS' -or $report.prepared -ne 'cancelled' -or $report.applying -ne 'recoveryRequired' -or $report.journalBoundBackup -ne $true -or $report.liveRestore -ne $false -or $report.packageMutation -ne $false) { throw 'Coordinator reboot evidence invalid.' }
      $facts.coordinatorRebootVerified = $true
      $facts.packageOperationHistoryAfterReboot = Invoke-PackageOperationHistoryGate -Phase afterReboot -EvidenceDirectory $evidence -ProjectRoot $projectRoot
      $reviewedId=(Get-Content "$evidence/reviewed-preparation.json" -Raw|ConvertFrom-Json).planId
      $reviewedReboot=Invoke-Guest "/root/package-reviewed-preparation-probe-bin verify-reboot /root/package-reviewed-preparation $reviewedId"
      [IO.File]::WriteAllText("$evidence/reviewed-preparation-reboot.json",$reviewedReboot,$utf8)
      $proof=$reviewedReboot|ConvertFrom-Json
      if($proof.status -ne 'PASS' -or $proof.planId -ne $reviewedId -or $proof.cancelledHistoryPreserved -ne $true -or $proof.replayRejected -ne $true -or $proof.packageMutation -ne $false -or $proof.canExecute -ne $false){throw 'Reviewed preparation reboot invalid'}
      $facts.reviewedPreparationReboot=$proof
      if($ValidateReviewedExecution){
        $device=Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-reviewed ] && [ "$(cat "$disk/size")" = 1048576 ] && basename "$disk"; done; true'
        if($device -notmatch '^vd[a-z]+$'){throw 'Reviewed execution disk missing after reboot'}
        $null=Invoke-Guest "mount -t ext4 -o nosuid,nodev,noexec /dev/$device /root/package-reviewed-execution-tests"
        $text=Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-reviewed-execution-probe-bin reopen $reviewedId"
        [IO.File]::WriteAllText("$evidence/reviewed-execution-reboot.json",$text,$utf8)
        $proof=$text|ConvertFrom-Json
        if($proof.status -ne 'PASS' -or $proof.planId -ne $reviewedId -or $proof.newKernel -ne $true -or $proof.recordState -ne 'recoveryRequired' -or $proof.liveRestore -ne $false -or $proof.canExecute -ne $false){throw 'Reviewed execution reboot invalid'}
        $facts.reviewedExecutionReboot=$proof
        $facts.dispatchPreparationReboot=Invoke-PackageDispatchPreparationGate -Phase reopen -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
        if($ValidateDispatchedExecution){
          if($DispatchedFault -eq 'receiver'){
            $facts.dispatchedInterruption=Invoke-PackageDispatchExecutionGate -Phase interrupt -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
          } elseif($DispatchedFault -eq 'parent') {
            $facts.dispatchedParentExit=Invoke-PackageDispatchExecutionGate -Phase parent-exit -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
          } elseif($DispatchedFault -eq 'ack') {
            $facts.dispatchedAckLoss=Invoke-PackageDispatchExecutionGate -Phase ack-loss -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
          } elseif($DispatchedFault -eq 'ack-early') {
            $facts.dispatchedAckEarly=Invoke-PackageDispatchExecutionGate -Phase ack-early -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
          } elseif($DispatchedFault -eq 'ack-discard') {
            $facts.dispatchedAckDiscard=Invoke-PackageDispatchExecutionGate -Phase ack-discard -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
          } else {
            $facts.dispatchedExecutionReboot=Invoke-PackageDispatchExecutionGate -Phase reopen -EvidenceDirectory $evidence -ProjectRoot $projectRoot -PlanId $reviewedId
          }
        }
      }
    }
  }
  if ($ValidateWorkloadLimits) {
    $limitsDevice=Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-limits ] && [ "$(cat "$disk/size")" = 1572864 ] && basename "$disk"; done; true'
    if($limitsDevice -notmatch '^vd[a-z]+$'){throw 'Resource limit disk missing after reboot'}
    $null=Invoke-Guest "mount -t ext4 -o nosuid,nodev,noexec /dev/$limitsDevice /root/package-workload-limit-tests"
    $limitsReopen=Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-reviewed-execution-probe-bin resource-limits-reopen $limitsId"
    [IO.File]::WriteAllText("$evidence/resource-limits-reopen.json",$limitsReopen,$utf8)
    $facts.workloadLimitReopen=$limitsReopen|ConvertFrom-Json
    Receive-GuestFile "/root/package-workload-limit-tests/service-preparation-reopen.json" "$evidence/service-preparation-reopen.json"
    if($facts.workloadLimitReopen.servicePreparationMemory.status -ne 'PASS' -or $facts.workloadLimitReopen.servicePreparationMemory.scope -ne 'originalCancelledPreparationNewKernelOnly' -or $facts.workloadLimitReopen.servicePreparationMemory.recordState -ne 'cancelled' -or $facts.workloadLimitReopen.servicePreparationMemory.reconstructionRejected -ne $true -or $facts.workloadLimitReopen.servicePreparationMemory.replayRejected -ne $true -or $facts.workloadLimitReopen.servicePreparationMemory.canExecute -ne $false){throw 'Cancelled preparation new-kernel recovery boundary missing'}

    if($facts.workloadLimitReopen.status -ne 'PASS' -or $facts.workloadLimitReopen.scope -ne 'resourceLimitDriftNewKernelPrivateRecoveryOnly' -or $facts.workloadLimitReopen.newKernel -ne $true -or $facts.workloadLimitReopen.liveRestore -ne $false -or $facts.workloadLimitReopen.recordState -ne 'recoveryRequired'){throw 'Resource limit drift private recovery invalid'}
    $null=Invoke-Guest 'sync; umount /root/package-workload-limit-tests'
  }
  $facts.databaseHashAfter = Invoke-Guest 'sha256sum /lib/apk/db/installed | cut -d" " -f1'
  $facts.networkHashAfter = Invoke-Guest 'sha256sum /etc/config/network | cut -d" " -f1'
  $facts.worldHashAfter = Invoke-Guest 'sha256sum /etc/apk/world | cut -d" " -f1'
  $facts.scriptsHashAfter = Invoke-Guest 'sha256sum /lib/apk/db/scripts.tar.gz | cut -d" " -f1'
  $facts.triggersHashAfter = Invoke-Guest 'sha256sum /lib/apk/db/triggers | cut -d" " -f1'
  if ($facts.scriptsHashBefore -ne $facts.scriptsHashAfter -or $facts.triggersHashBefore -ne $facts.triggersHashAfter) { throw 'Installed scripts or triggers not restored after stale-state checks.' }
  $facts.installedHooksContentUnmodified = $true
  if ($facts.worldHashBefore -ne $facts.worldHashAfter) { throw 'APK world changed' }
  $facts.guestWorldUnmodified = $true
  if ($facts.databaseHashBefore -ne $facts.databaseHashAfter -or $facts.networkHashBefore -ne $facts.networkHashAfter) { throw 'Real database or network configuration changed.' }
  $facts.guestDatabaseUnmodified = $true
  $facts.guestNetworkUnmodified = $true
} catch {
  $runError = $_.Exception.Message
} finally {
  if ($process -and !$process.HasExited) {
    Stop-Process -Id $process.Id -ErrorAction SilentlyContinue
    Wait-Process -Id $process.Id -Timeout 5 -ErrorAction SilentlyContinue
  }
  # Test-session material only; no reusable credentials are kept in evidence.
  if (Test-Path -LiteralPath "$evidence/request.tmp") { Remove-Item -LiteralPath "$evidence/request.tmp" }
}
$baseAfter = (Get-FileHash -LiteralPath $resolvedImagePath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($baseBefore -ne $baseAfter) { $runError = 'The frozen base image changed.' }
$result = [ordered]@{ validation=$(if ($ValidateArtifacts) {'STAGE6-PACKAGE-ARTIFACTS-001'} elseif ($ValidateJournal) {'STAGE6-PACKAGE-JOURNAL-001'} elseif ($ValidatePreflight) {'STAGE6-PACKAGE-PREFLIGHT-001'} else {'STAGE6-PACKAGE-METADATA-001'}); status= $(if ($runError) {'FAILED'} else {'PASS'}); timestamp=$timestamp;
  binarySha256=$binaryHash; temporarySnapshot=$true; networksRestricted=$true; managementBind='127.0.0.1'; managementPort=$managementPort;
  baseImageHashBefore=$baseBefore; baseImageHashAfter=$baseAfter; baseImageUnmodified=($baseBefore -eq $baseAfter); facts=$facts; trace=@($trace); error=$runError }
[IO.File]::WriteAllText("$evidence/result.json",($result | ConvertTo-Json -Depth 32),$utf8)
if ($runError) { throw "$runError Evidence: $evidence/result.json" }
[pscustomobject]@{ Result='PASS'; Packages=$facts.packageCount; Evidence="$evidence/result.json" }
