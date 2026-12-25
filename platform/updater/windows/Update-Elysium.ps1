#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Router,
    [string]$PackagePath,
    [pscredential]$Credential,
    [scriptblock]$ConfirmAction
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http

function Select-UpdateFile {
    Add-Type -AssemblyName System.Windows.Forms
    $picker = New-Object System.Windows.Forms.OpenFileDialog
    try {
        $picker.Title = '选择 Elysium OS 签名升级包'
        $picker.Filter = '签名升级包 (*.elyupd)|*.elyupd'
        if ($picker.ShowDialog() -ne 'OK') { throw '已取消选择文件。' }
        $picker.FileName
    } finally { $picker.Dispose() }
}

function Get-UpdateIdentity($stream) {
    $reader = [IO.BinaryReader]::new($stream, [Text.Encoding]::UTF8, $true)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        if ([BitConverter]::ToString($reader.ReadBytes(8)) -cne '45-4C-59-55-50-44-31-00') { throw '请选择 .elyupd 签名升级包。' }
        $length = $reader.ReadUInt32()
        if ($length -lt 1 -or $length -gt 16384) { throw '升级包清单长度无效。' }
        $stream.Position = 76
        $manifestBytes = $reader.ReadBytes($length)
        if ($manifestBytes.Length -ne $length) { throw '升级包清单不完整。' }
        $manifest = [Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json
        $digest = [BitConverter]::ToString($sha.ComputeHash($manifestBytes)).Replace('-','').ToLowerInvariant()
        if ($manifest.product -cne 'Elysium OS' -or $manifest.architecture -cne 'x86_64' -or
            $manifest.layout -cne 'elysium-single-v1-development' -or $manifest.schemaVersion -ne 1 -or
            $manifest.configurationSchema -ne 2 -or $manifest.version -cnotmatch '^[a-zA-Z0-9._-]{1,64}$' -or
            [uint64]$manifest.releaseCounter -eq 0 -or [long]$manifest.rootfs.bytes -ne 512MB -or
            [long]$manifest.kernel.bytes -le 0 -or [long]$manifest.kernel.bytes -gt 20MB -or
            $stream.Length -ne (76L + $length + [long]$manifest.kernel.bytes + [long]$manifest.rootfs.bytes)) {
            throw '所选文件不符合 x86-64 单系统升级包格式或长度要求。'
        }
        # Verify the selected bytes even when the same manifest was staged in an earlier run.
        $buffer = New-Object byte[] (1MB)
        foreach ($payload in @($manifest.kernel, $manifest.rootfs)) {
            $sha.Initialize()
            $remaining = [long]$payload.bytes
            while ($remaining -gt 0) {
                $read = $stream.Read($buffer, 0, [int][Math]::Min($remaining, $buffer.Length))
                if ($read -le 0) { throw '升级包不完整。' }
                $null = $sha.TransformBlock($buffer, 0, $read, $null, 0)
                $remaining -= $read
            }
            $null = $sha.TransformFinalBlock($buffer, 0, 0)
            if ([BitConverter]::ToString($sha.Hash).Replace('-','').ToLowerInvariant() -cne $payload.sha256) {
                throw '升级包内容与清单校验值不符，请重新取得完整文件。'
            }
        }
        $stream.Position = 0
        [pscustomobject]@{version=$manifest.version; counter=[uint64]$manifest.releaseCounter; digest=$digest; bytes=$stream.Length}
    } finally { $sha.Dispose(); $reader.Dispose() }
}

function Invoke-RouterApi([string]$Path, [string]$Method='GET', $Body, [IO.Stream]$File, [int]$Expected=200) {
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), $origin + $Path)
    $response = $null
    $deadline = New-Object Threading.CancellationTokenSource
    try {
        $deadline.CancelAfter([TimeSpan]::FromSeconds($(if ($File) { 360 } else { 15 })))
        if ($Method -ne 'GET') {
            $request.Headers.Add('Origin', $origin)
            if ($Path -ne '/api/v1/auth/login') { $request.Headers.Add('X-Elysium-CSRF', $script:csrf) }
        }
        if ($File) {
            $request.Content = [Net.Http.StreamContent]::new($File)
            $request.Content.Headers.ContentType = [Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
            $request.Content.Headers.ContentLength = $File.Length
        } elseif ($null -ne $Body) {
            $request.Content = [Net.Http.StringContent]::new(($Body | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, 'application/json')
        }
        $response = $http.SendAsync($request, $deadline.Token).GetAwaiter().GetResult()
        $raw = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ([int]$response.StatusCode -ne $Expected) {
            $code = ''
            try { $code = [string](ConvertFrom-Json $raw).error } catch {}
            if ($code -cnotmatch '^[a-z0-9_]{1,80}$') { $code = '' }
            $reason = switch ($code) {
                'invalid_update_bundle' { '设备拒绝了升级包的签名、版本、布局或文件校验。' }
                'update_storage_full' { '应用分区的可用空间不足。' }
                'update_upload_exists' { '已有另一份已暂存的升级包。' }
                'update_upload_busy' { '设备正在执行升级，请完成当前操作后重试。' }
                'invalid_credentials' { '请核对管理账号和密码。' }
                default { '请检查管理地址和设备当前状态。' }
            }
            $failure = [InvalidOperationException]::new("$reason (HTTP $([int]$response.StatusCode) $code)")
            $failure.Data['HttpStatus'] = [int]$response.StatusCode
            throw $failure
        }
        ConvertFrom-Json $raw
    } finally {
        if ($response) { $response.Dispose() }
        $request.Dispose()
        $deadline.Dispose()
    }
}

function Connect-Router {
    $login = Invoke-RouterApi '/api/v1/auth/login' POST @{username=$Credential.UserName;password=$Credential.GetNetworkCredential().Password}
    $session = Invoke-RouterApi '/api/v1/auth/session'
    if (!$session.authenticated -or !$session.csrfToken -or $login.csrfToken -cne $session.csrfToken -or
        $session.username -cne $Credential.UserName -or $session.capabilities -cnotcontains 'system.update.write') {
        throw [UnauthorizedAccessException]::new('管理账号缺少系统升级权限，或登录会话无效。')
    }
    $script:csrf = $session.csrfToken
}

function Confirm-Instruction([string]$Expected) {
    Write-Host "请输入 $Expected 确认。直接回车即可退出。"
    $answer = if ($ConfirmAction) { & $ConfirmAction $Expected } else { Read-Host }
    [string]$answer -ceq $Expected
}

function Test-Receipt($record) {
    $record -and $record.status -ceq 'staged' -and $record.version -ceq $selected.version -and
        [uint64]$record.releaseCounter -eq $selected.counter -and $record.manifestSha256 -ceq $selected.digest -and
        [long]$record.bytes -eq $selected.bytes
}

function Read-UpdateStatus {
    $state = Invoke-RouterApi '/api/v1/system/update/status'
    if ($state.schemaVersion -ne 1 -or !$state.available -or $state.current.slot -cne 'system') {
        throw '设备未报告可用的单系统升级状态。请核对管理地址和当前系统版本。'
    }
    $state
}

function Assert-UpdateMayProceed($state) {
    if ($selected.counter -le [uint64]$state.current.releaseCounter) { throw '请选择版本编号高于当前系统的升级包。' }
    if ($state.busy -or $state.phase -cnotin @('idle','confirmed','prepared','awaitingBoot')) {
        throw "设备目前处于 $($state.phase) 状态，请先查看现有升级进度。"
    }
    if ($state.phase -cin @('prepared','awaitingBoot') -and $state.operation.manifestSha256 -cne $selected.digest) {
        throw '设备已安排了另一份升级包，请先在后台检查。'
    }
}

function Submit-UpdateTask([string]$Action) {
    $reply = Invoke-RouterApi '/api/v1/system/update/task' POST @{action=$Action;manifestSha256=$selected.digest} -Expected 202
    $admission = $reply.task
    if ($admission.state -cne 'accepted' -or $admission.action -cne $Action -or
        $admission.manifestSha256 -cne $selected.digest -or $admission.id -cnotmatch '^[a-f0-9]{64}$') {
        throw "设备没有确认升级操作 $Action。"
    }
    if ($Action -ceq 'restart') { return $admission }
    $end = [DateTime]::UtcNow.AddMinutes(10)
    do {
        Start-Sleep -Seconds 1
        $task = (Invoke-RouterApi '/api/v1/system/update/task').task
        if ($task.id -cne $admission.id -or $task.manifestSha256 -cne $selected.digest -or $task.action -cne $Action) {
            throw '设备当前操作已变更，请查看后台升级状态。'
        }
        if ($task.state -ceq 'succeeded') { return $task }
        if ($task.state -cnotin @('accepted','running')) { throw "设备执行升级操作 $Action 失败。请查看后台升级状态。" }
    } while ([DateTime]::UtcNow -lt $end)
    throw "升级操作 $Action 仍未确认完成。请查看后台状态，避免重复提交。"
}

function Wait-Installed($admission) {
    $end = [DateTime]::UtcNow.AddMinutes(10)
    do {
        Start-Sleep -Seconds 3
        try { $session = Invoke-RouterApi '/api/v1/auth/session' } catch { continue }
        if (!$session.enabled) { continue }
        if (!$session.authenticated) {
            try { Connect-Router } catch {
                if ($_.Exception -is [UnauthorizedAccessException] -or $_.Exception.Data['HttpStatus'] -in @(401,403,429)) { throw }
                continue
            }
        }
        try { $state = Read-UpdateStatus } catch { continue }
        if ($state.phase -ceq 'confirmed' -and [uint64]$state.current.releaseCounter -eq $selected.counter -and
            $state.current.version -ceq $selected.version -and $state.operation.manifestSha256 -ceq $selected.digest) { return }
        try { $task = (Invoke-RouterApi '/api/v1/system/update/task').task } catch { continue }
        if ($task.id -ceq $admission.id -and $task.state -ceq 'failed') { throw '设备拒绝重启，请查看后台升级状态。' }
    } while ([DateTime]::UtcNow -lt $end)
    throw "重启请求已受理，但在十分钟内未能确认目标版本。请访问 $origin 查看当前系统版本。"
}

Write-Host 'Elysium OS 单系统签名升级'
if (!$Router) { $Router = Read-Host '请输入路由器管理地址（例如 http://10.0.11.11）' }
$destination = $null
if (![Uri]::TryCreate($Router, [UriKind]::Absolute, [ref]$destination) -or
    $destination.Scheme -notin @('http','https') -or $destination.AbsolutePath -ne '/' -or
    $destination.Query -or $destination.Fragment -or $destination.UserInfo) { throw '请输入完整的 http 或 https 管理地址，只保留主机名和端口。' }
$origin = $destination.GetLeftPart([UriPartial]::Authority)
if (!$PackagePath) { $PackagePath = Select-UpdateFile }
$fileInfo = Get-Item -LiteralPath $PackagePath
if ($fileInfo -isnot [IO.FileInfo] -or $fileInfo.Extension -ine '.elyupd') { throw '请选择 .elyupd 签名升级包。' }
Write-Host "管理地址  $origin"
Write-Host "升级文件  $($fileInfo.FullName)"
Write-Host '正在校验本地文件……'
$stream = [IO.File]::Open($fileInfo.FullName, 'Open', 'Read', 'Read')
$http = $null
$script:csrf = $null
try {
    $selected = Get-UpdateIdentity $stream
    Write-Host "文件版本  $($selected.version)（r$($selected.counter)）"
    if (!$Credential) {
        if ($destination.Scheme -ceq 'http') { Write-Host '当前地址使用 HTTP，请确认已连接到自己的路由器管理网络。' }
        $name = Read-Host '路由器管理账号（回车使用 Elysium）'
        if (!$name) { $name = 'Elysium' }
        $Credential = [pscredential]::new($name, (Read-Host -AsSecureString "请输入 $origin 的管理密码"))
    }
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    $handler.CookieContainer = [Net.CookieContainer]::new()
    $http = [Net.Http.HttpClient]::new($handler)
    $http.Timeout = [TimeSpan]::FromMinutes(7)
    $http.MaxResponseContentBufferSize = 65536
    $http.DefaultRequestHeaders.ExpectContinue = $false
    Connect-Router
    $state = Read-UpdateStatus
    Write-Host "当前系统  $($state.current.version)（r$($state.current.releaseCounter)）"
    Assert-UpdateMayProceed $state
    $uploadPath = '/api/v1/system/update/upload'
    $staged = (Invoke-RouterApi $uploadPath).upload
    if (!(Test-Receipt $staged)) {
        if ($staged -and !($state.phase -ceq 'confirmed' -and $staged.manifestSha256 -ceq $state.operation.manifestSha256 -and
            [uint64]$staged.releaseCounter -eq [uint64]$state.current.releaseCounter)) {
            Write-Host "设备上另有一份暂存包 r$($staged.releaseCounter)。上传所选文件需要先移除这份暂存包。"
            if (!(Confirm-Instruction "REPLACE r$($staged.releaseCounter)")) { Write-Host '已保留设备上的暂存包。'; return }
            $now = (Invoke-RouterApi $uploadPath).upload
            if (!$now -or $now.manifestSha256 -cne $staged.manifestSha256) { throw '设备上的暂存包已变化，请重新检查。' }
            $null = Invoke-RouterApi $uploadPath DELETE
        }
        Write-Host "正在上传至 $origin 并由设备验签……"
        $receipt = Invoke-RouterApi $uploadPath POST -File $stream -Expected 201
        if (!(Test-Receipt $receipt)) { throw '设备回报的签名清单与所选文件不符。' }
        $staged = (Invoke-RouterApi $uploadPath).upload
    }
    if (!(Test-Receipt $staged) -or $staged.canPrepare -ne $true) { throw '设备没有确认此升级包可安装。' }
    Write-Host "设备已验签并暂存 $($selected.version)。直接回车即可结束，稍后可再次打开工具安装。"
    $outcome = [ordered]@{status='STAGED';router=$origin;version=$selected.version;releaseCounter=$selected.counter;manifestSha256=$selected.digest}
    Write-Host "如需立即将 $origin 升级到 r$($selected.counter) 并重启，请确认。重启期间网络会暂时中断。"
    if (!(Confirm-Instruction "INSTALL r$($selected.counter)")) { Write-Host '升级包已就绪。'; return [pscustomobject]$outcome }
    $state = Read-UpdateStatus
    Assert-UpdateMayProceed $state
    if ($state.phase -cin @('idle','confirmed')) { Write-Host '正在准备安装……'; $null = Submit-UpdateTask 'prepare' }
    if ($state.phase -cne 'awaitingBoot') { Write-Host '正在安排升级……'; $null = Submit-UpdateTask 'schedule' }
    Write-Host '正在请求重启。请保持设备通电，工具会自动确认重启后的版本。'
    $restart = Submit-UpdateTask 'restart'
    Wait-Installed $restart
    Write-Host "升级成功。已重新登录 $origin 并确认运行版本 $($selected.version)。"
    $outcome.status = 'CONFIRMED'
    [pscustomobject]$outcome
} finally {
    if ($http) {
        if ($script:csrf) { try { $null = Invoke-RouterApi '/api/v1/auth/logout' POST } catch {} }
        $http.Dispose()
    }
    $script:csrf = $null
    $stream.Dispose()
}
