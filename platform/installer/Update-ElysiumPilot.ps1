#requires -Version 7.0
[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [Parameter(Mandatory)][string]$BundleManifest,
    [uri]$Router = 'http://10.0.11.11',
    [pscredential]$Credential,
    [switch]$Install
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$address = $null
if (!$Router.IsAbsoluteUri -or $Router.Scheme -notin @('http','https') -or
    $Router.AbsolutePath -ne '/' -or $Router.Query -or $Router.Fragment -or $Router.UserInfo -or
    ![Net.IPAddress]::TryParse($Router.Host,[ref]$address) -or
    $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
    throw 'Specify the router IPv4 management origin, such as http://10.0.11.11.'
}
$ip = $address.GetAddressBytes()
if ($ip[0] -notin @(10,127) -and !($ip[0] -eq 172 -and $ip[1] -ge 16 -and $ip[1] -le 31) -and
    !($ip[0] -eq 192 -and $ip[1] -eq 168)) {
    throw 'Connect to the router using its private management address.'
}
$origin = $Router.GetLeftPart([UriPartial]::Authority)
$manifestPath = (Resolve-Path -LiteralPath $BundleManifest).ProviderPath
if ((Get-Item -LiteralPath $manifestPath).Length -gt 65536) { throw 'Update receipt exceeds the size limit.' }
$signed = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($signed.status -cne 'BUILT' -or $signed.manifest.product -cne 'Elysium OS' -or
    $signed.manifest.architecture -cne 'x86_64' -or $signed.manifest.configurationSchema -ne 2 -or
    $signed.manifestSha256 -cnotmatch '^[a-f0-9]{64}$' -or $signed.bundle.sha256 -cnotmatch '^[a-f0-9]{64}$' -or
    $signed.bundle.filename -cnotmatch '^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}\.elyupd$' -or
    [IO.Path]::GetFileName($signed.bundle.filename) -cne $signed.bundle.filename) {
    throw 'Invalid x86-64 update receipt.'
}
$bundle = Join-Path (Split-Path -Parent $manifestPath) $signed.bundle.filename
if ((Get-Item -LiteralPath $bundle).Length -ne $signed.bundle.bytes -or
    (Get-FileHash -LiteralPath $bundle -Algorithm SHA256).Hash.ToLowerInvariant() -cne $signed.bundle.sha256) {
    throw 'Update file differs from the selected receipt.'
}
$targetCounter = [uint64]$signed.manifest.releaseCounter
$targetHash = $signed.manifestSha256
if (!$Credential) { $Credential = Get-Credential -UserName 'Elysium' -Message 'Sign in to the wired Elysium OS management page' }
if (!$Credential) { throw 'Login cancelled.' }

function Connect-Router {
    $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $loginBody = @{username=$Credential.UserName;password=$Credential.GetNetworkCredential().Password} | ConvertTo-Json -Compress
    $login = Invoke-RestMethod -Uri "$origin/api/v1/auth/login" -Method POST -ContentType application/json -Body $loginBody -WebSession $session -Headers @{Origin=$origin} -NoProxy -MaximumRedirection 0 -TimeoutSec 8
    if (!$login.authenticated -or !$login.csrfToken) { throw 'Router did not provide an authenticated session.' }
    @{session=$session;headers=@{Origin=$origin;'X-Elysium-CSRF'=$login.csrfToken}}
}
function Read-Router([string]$Endpoint,$Connection) {
    Invoke-RestMethod -Uri "$origin/api/v1/system/update/$Endpoint" -WebSession $Connection.session -NoProxy -MaximumRedirection 0 -TimeoutSec 8
}
function Submit-Task([string]$Action,$Connection) {
    $reply = Invoke-WebRequest -Uri "$origin/api/v1/system/update/task" -Method POST -ContentType application/json -Body (@{action=$Action;manifestSha256=$targetHash}|ConvertTo-Json -Compress) -WebSession $Connection.session -Headers $Connection.headers -NoProxy -MaximumRedirection 0 -TimeoutSec 10
    $task = ($reply.Content|ConvertFrom-Json).task
    if ($reply.StatusCode -ne 202 -or $task.state -cne 'accepted' -or $task.action -cne $Action -or
        $task.manifestSha256 -cne $targetHash -or $task.id -cnotmatch '^[a-f0-9]{64}$') { throw "Router did not accept update action $Action." }
    $task
}
function Wait-Task($Admission,$Connection) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while ($timer.Elapsed.TotalSeconds -lt 120) {
        $task = (Read-Router 'task' $Connection).task
        if (!$task -or $task.id -cne $Admission.id) { throw 'The active update task changed. Read router status before resuming.' }
        if ($task.state -ceq 'succeeded') { return }
        if ($task.state -ceq 'failed') { throw "Router update action $($task.action) failed: $($task.error)." }
        Start-Sleep -Milliseconds 500
    }
    throw 'The update task is still unconfirmed. Read router status before resuming.'
}

$connection = Connect-Router
$current = Read-Router 'status' $connection
if ($current.schemaVersion -ne 1 -or !$current.available -or $current.current.slot -cnotin @('A','B','system')) {
    throw 'The router does not report a supported system partition.'
}
$expectedSlot = @{ A='B'; B='A'; system='system' }[$current.current.slot]
$preview = [ordered]@{
    status='VERIFIED_FILE';router=$origin;phase=$current.phase;currentVersion=$current.current.version
    currentCounter=$current.current.releaseCounter;currentSlot=$current.current.slot
    targetVersion=$signed.manifest.version;targetCounter=$targetCounter;manifestSha256=$targetHash
}
if (!$Install) { [pscustomobject]$preview; return }
if ($targetCounter -le [uint64]$current.current.releaseCounter) { throw 'Select an update newer than the installed release counter.' }
if ($current.busy -or $current.phase -notin @('idle','confirmed','prepared','awaitingBoot')) { throw "Resolve the existing update phase ($($current.phase)) before installing." }
if ($current.phase -in @('prepared','awaitingBoot') -and (!$current.operation -or $current.operation.manifestSha256 -cne $targetHash)) {
    throw 'A different update is already prepared. This tool will not replace it.'
}
$preview
if (!$PSCmdlet.ShouldProcess($origin,"Install signed update $($signed.manifest.version) ($targetCounter) and restart the router")) { return }

if ($current.phase -in @('idle','confirmed')) {
    $staged = (Read-Router 'upload' $connection).upload
    if ($staged -and $staged.manifestSha256 -cne $targetHash) { throw 'A different signed update is already staged.' }
    if (!$staged) {
        $upload = Invoke-WebRequest -Uri "$origin/api/v1/system/update/upload" -Method POST -ContentType application/octet-stream -InFile $bundle -WebSession $connection.session -Headers $connection.headers -NoProxy -MaximumRedirection 0 -TimeoutSec 360
        $receipt = $upload.Content | ConvertFrom-Json
        if ($upload.StatusCode -ne 201 -or $receipt.status -cne 'staged' -or $receipt.manifestSha256 -cne $targetHash -or
            [uint64]$receipt.releaseCounter -ne $targetCounter -or $receipt.bytes -ne $signed.bundle.bytes) {
            throw 'The router did not confirm the staged update identity.'
        }
    }
    Wait-Task (Submit-Task 'prepare' $connection) $connection
}
if ($current.phase -ne 'awaitingBoot') { Wait-Task (Submit-Task 'schedule' $connection) $connection }
$null = Submit-Task 'restart' $connection

$timer = [Diagnostics.Stopwatch]::StartNew()
$renewed = $null
while ($timer.Elapsed.TotalSeconds -lt 180) {
    Start-Sleep -Seconds 2
    try {
        if (!$renewed) { $renewed = Connect-Router }
        $observed = Read-Router 'status' $renewed
    } catch {
        $renewed = $null
        continue
    }
    if ($observed.phase -ceq 'confirmed' -and $observed.current.slot -ceq $expectedSlot -and
        [uint64]$observed.current.releaseCounter -eq $targetCounter -and $observed.current.version -ceq $signed.manifest.version -and
        $observed.operation.manifestSha256 -ceq $targetHash) {
        [pscustomobject]@{status='CONFIRMED';router=$origin;version=$observed.current.version;slot=$observed.current.slot;releaseCounter=$targetCounter}
        return
    }
}
throw 'The router has not confirmed the target release. Read update status before retrying.'
