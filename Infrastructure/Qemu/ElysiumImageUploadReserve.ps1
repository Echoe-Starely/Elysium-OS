function Test-ImageUploadReserve([ValidateSet('initial','restart','upgrade')][string]$Stage) {
    $origin = "http://127.0.0.1:$httpPort"
    $base = "$origin/api/v1/storage"
    $reserve = "$base/files/reserve"
    $session = $script:secureSession
    $writeHeaders = @{Origin=$origin;'X-Elysium-CSRF'=$script:secureCsrf}
    $defaultBytes = 16L * 1024 * 1024
    $largeBytes = 4L * 1024 * 1024

    function Reserve-Request([string]$Body, [hashtable]$Headers = $writeHeaders) {
        $requestSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
        $requestSession.Cookies = $session.Cookies
        Invoke-WebRequest -Uri $reserve -WebSession $requestSession -Method PUT -Body $Body -Headers $Headers -ContentType application/json -SkipHttpErrorCheck -TimeoutSec 10
    }

    function Reserve-Get {
        $reply = Invoke-WebRequest -Uri $reserve -WebSession $session -SkipHttpErrorCheck -TimeoutSec 10
        $record = $reply.Content | ConvertFrom-Json
        if ($reply.StatusCode -ne 200 -or $record.schemaVersion -ne 1 -or $record.scope -cne 'nativeFileUploads' -or
            $record.defaultMinimumFreeBytes -ne $defaultBytes -or $record.maximumMinimumFreeBytes -ne 17592186044416L) {
            throw ('Invalid native file upload reserve: ' + $reply.Content)
        }
        $proof.observations += ,$record
        $record
    }

    function Reserve-RejectUpload {
        $socket = [Net.Sockets.TcpClient]::new('127.0.0.1', $httpPort)
        try {
            $stream = $socket.GetStream()
            $stream.ReadTimeout = 3000
            $cookie = $session.Cookies.GetCookieHeader([uri]$reserve)
            $lines = @('POST /api/v1/storage/files/upload?file=cmVzZXJ2ZS1ibG9ja2VkLmJpbg HTTP/1.1',
                "Host: 127.0.0.1:$httpPort", "Origin: $origin", 'Content-Type: application/octet-stream',
                "Content-Length: $largeBytes", 'Connection: close', "Cookie: $cookie", "X-Elysium-CSRF: $script:secureCsrf")
            $header = [Text.Encoding]::ASCII.GetBytes(($lines -join "`r`n") + "`r`n`r`n")
            $stream.Write($header, 0, $header.Length)
            $reader = [IO.StreamReader]::new($stream)
            $line = $reader.ReadLine()
            if ($line -notmatch '^HTTP/1\.1 507 ') { throw "Reserve did not refuse from headers alone ($line)." }
            do { $line = $reader.ReadLine() } while ($null -ne $line -and $line -cne '')
            $body = $reader.ReadToEnd() | ConvertFrom-Json
            if ($body.error -cne 'storage_upload_reserve_protected') { throw "Unexpected upload refusal $($body.error)." }
            @{status=507;error=$body.error;declaredBytes=$largeBytes;sentBodyBytes=0}
        } finally { $socket.Dispose() }
    }

    function Reserve-Upload([string]$Token, [int]$Size, [byte]$FirstByte) {
        $bytes = [byte[]]::new($Size)
        $bytes[0] = $FirstByte
        $reply = Invoke-WebRequest -Uri "$base/files/upload?file=$Token" -WebSession $session -Method POST -Body $bytes -Headers $writeHeaders -ContentType application/octet-stream -SkipHttpErrorCheck -TimeoutSec 15
        if ($reply.StatusCode -ne 201 -or ($reply.Content | ConvertFrom-Json).bytes -ne $Size) { throw ('Upload failed: ' + $reply.Content) }
        @{status=201;bytes=$Size;sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()}
    }

    function Reserve-ReadSmall {
        $reply = Invoke-WebRequest -Uri "$base/files/download?file=cmVzZXJ2ZS1zbWFsbC5iaW4" -WebSession $session -TimeoutSec 10
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$reply.Content)).ToLowerInvariant()
        if ($reply.StatusCode -ne 200 -or $hash -cne $proof.small.sha256) { throw 'Previously uploaded bytes changed.' }
        $hash
    }

    if ($Stage -eq 'initial') {
        $facts.uploadReserve = [ordered]@{status='RUNNING';restartChecks=@();observations=@()}
        $proof = $facts.uploadReserve
        $proof.default = Reserve-Get
        if ($proof.default.minimumFreeBytes -ne $defaultBytes) { throw 'Fresh Data did not use the default floor.' }
        $proof.anonymous = [int](Invoke-WebRequest -Uri $reserve -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
        $proof.missingCsrf = [int](Reserve-Request '{"minimumFreeBytes":16777216}' @{Origin=$origin}).StatusCode
        $proof.crossOrigin = [int](Reserve-Request '{"minimumFreeBytes":16777216}' @{Origin='http://localhost:9';'X-Elysium-CSRF'=$script:secureCsrf}).StatusCode
        if ($proof.anonymous -ne 401 -or $proof.missingCsrf -ne 403 -or $proof.crossOrigin -ne 403) { throw 'Reserve authorization gate failed.' }
        $proof.invalid = @(
            foreach ($bad in @('{"minimumFreeBytes":0}','{"minimumFreeBytes":16777216,"minimumFreeBytes":16777216}','{"minimumFreeBytes":16777216,"extra":true}','[16777216]')) {
                $failed = Reserve-Request $bad
                if ($failed.StatusCode -ne 400) { throw 'Reserve accepted an invalid request.' }
                [int]$failed.StatusCode
            }
        )
        $pool = (Invoke-WebRequest -Uri "$base/pool" -WebSession $session -TimeoutSec 10).Content | ConvertFrom-Json
        $proof.poolAvailableBytes = $pool.availableBytes
        $impossible = Reserve-Request (@{minimumFreeBytes=$pool.availableBytes+$largeBytes} | ConvertTo-Json -Compress)
        $proof.impossible = @{status=[int]$impossible.StatusCode;error=($impossible.Content | ConvertFrom-Json).error}
        if ($proof.impossible.status -ne 409 -or $proof.impossible.error -cne 'storage_upload_reserve_exceeds_available_space') { throw 'Reserve accepted a floor above free space.' }
        $proof.raisedBytes = $pool.availableBytes - 2L * 1024 * 1024
        if ($proof.raisedBytes -le $defaultBytes) { throw 'Fixture has too little capacity.' }
        $raise = Reserve-Request (@{minimumFreeBytes=$proof.raisedBytes} | ConvertTo-Json -Compress)
        if ($raise.StatusCode -ne 200 -or (Reserve-Get).minimumFreeBytes -ne $proof.raisedBytes) { throw 'Reserve did not persist the new floor.' }
        $proof.denied = Reserve-RejectUpload
        $proof.small = Reserve-Upload 'cmVzZXJ2ZS1zbWFsbC5iaW4' 256 71
        $null = Reserve-ReadSmall
    } else {
        $proof = $facts.uploadReserve
        $setting = Reserve-Get
        if ($setting.minimumFreeBytes -ne $proof.raisedBytes) { throw 'Reserve changed after the boot transition.' }
        $identity = Secure-Status
        $proof.restartChecks += ,@{slot=$identity.current.slot;counter=$identity.current.releaseCounter;minimumFreeBytes=$setting.minimumFreeBytes;smallSha256=(Reserve-ReadSmall);rejection=(Reserve-RejectUpload)}
        if ($Stage -eq 'upgrade') {
            $lower = Reserve-Request '{"minimumFreeBytes":16777216}'
            if ($lower.StatusCode -ne 200 -or (Reserve-Get).minimumFreeBytes -ne $defaultBytes) { throw 'Could not restore the default floor.' }
            $proof.afterLowering = Reserve-Upload 'cmVzZXJ2ZS1ibG9ja2VkLmJpbg' $largeBytes 19
            $proof.status = 'PASS'
        }
    }
    Secure-Gateway
}
