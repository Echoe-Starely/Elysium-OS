function Test-ImageStorageUsage([string]$Stage) {
    $base = "http://127.0.0.1:$httpPort/api/v1/storage"
    if (!$facts.storageUsage) { $facts.storageUsage = [ordered]@{} }
    $proof = $facts.storageUsage
    function Read-Usage {
        $response = Invoke-WebRequest -Uri "$base/usage" -WebSession $script:secureSession -SkipHttpErrorCheck -TimeoutSec 10
        if ($response.StatusCode -ne 200) { throw ('Usage request failed: '+$response.Content) }
        $response.Content | ConvertFrom-Json
    }
    function Wait-Usage {
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $running = Read-Usage
        if ($running.state -ne 'running' -or $null -ne $running.report) { throw 'A fresh usage scan did not start in the background.' }
        do {
            $value = Read-Usage
            if ($value.state -eq 'complete') {
                if (!$value.report.complete -or $value.report.scannedEntries -gt 16384 -or $value.report.transactionalSnapshot -or !$value.report.recycleIncludesMetadata) {
                    throw 'Usage metadata differs.'
                }
                return $value
            }
            if ($value.state -ne 'running') { throw ('Usage scan did not complete: '+($value | ConvertTo-Json -Compress -Depth 10)) }
            Start-Sleep -Milliseconds 50
        } while ($watch.Elapsed.TotalSeconds -lt 10)
        throw 'Usage scan timed out.'
    }
    function Write-Usage([string]$Path,[string]$Body) {
        $headers = @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf}
        $response = Invoke-WebRequest -Uri "$base/files$Path" -WebSession $script:secureSession -Headers $headers -Method POST -Body $Body -ContentType application/json -SkipHttpErrorCheck -TimeoutSec 10
        if ($response.StatusCode -ne 200) { throw ('Usage fixture action failed: '+$response.Content) }
        $response.Content | ConvertFrom-Json
    }
    switch ($Stage) {
        'initial' {
            $proof.anonymous = [int](Invoke-WebRequest -Uri "$base/usage" -SkipHttpErrorCheck -TimeoutSec 10).StatusCode
            if ($proof.anonymous -ne 401) { throw 'Usage observations require authorization.' }
            $proof.initial = Wait-Usage
            if ($proof.initial.report.userFiles.regularFiles -ne 0 -or $proof.initial.report.recycle.regularFiles -ne 0) { throw 'The usage fixture did not start with empty file areas.' }
            $headers = @{Origin="http://127.0.0.1:$httpPort";'X-Elysium-CSRF'=$script:secureCsrf}
            foreach ($sample in @(@{token='dXNhZ2UuYmlu';bytes=[byte[]]::new(1048576)},@{token='ZW1wdHk';bytes=[byte[]]::new(0)})) {
                $upload = Invoke-WebRequest -Uri ("$base/files/upload?file="+$sample.token) -WebSession $script:secureSession -Method POST -Headers $headers -Body $sample.bytes -ContentType application/octet-stream -SkipHttpErrorCheck -TimeoutSec 10
                if ($upload.StatusCode -ne 201) { throw ('Could not populate usage fixture: '+$upload.Content) }
            }
            Start-Sleep -Seconds 6
            $proof.populated = Wait-Usage
            if ($proof.populated.report.userFiles.logicalBytes -ne 1048576 -or $proof.populated.report.userFiles.regularFiles -ne 2 -or $proof.populated.report.userFiles.allocatedBytes -lt 1048576) { throw 'Visible file usage does not match uploaded samples.' }
            $proof.recycledId = (Write-Usage '/recycle' '{"entry":"dXNhZ2UuYmlu"}').entry.id
            Start-Sleep -Seconds 6
            $proof.recycled = Wait-Usage
            if ($proof.recycled.report.userFiles.logicalBytes -ne 0 -or $proof.recycled.report.userFiles.regularFiles -ne 1 -or $proof.recycled.report.recycle.logicalBytes -lt 1048576) { throw 'Recycled content did not move between accounting domains.' }
            Secure-Gateway
        }
        'restart' {
            $proof.restarted = Wait-Usage
            if ($proof.restarted.report.recycle.logicalBytes -ne $proof.recycled.report.recycle.logicalBytes) { throw 'Recycle usage changed after restart.' }
        }
        'upgrade' {
            $proof.upgraded = Wait-Usage
            if ($proof.upgraded.report.recycle.logicalBytes -ne $proof.recycled.report.recycle.logicalBytes) { throw 'Recycle usage changed after upgrade.' }
            $null = Write-Usage '/recycle/removal' (@{id=$proof.recycledId;confirm=$true}|ConvertTo-Json -Compress)
            Start-Sleep -Seconds 6
            $proof.removed = Wait-Usage
            if ($proof.removed.report.recycle.logicalBytes -ge 1048576 -or $proof.removed.report.userFiles.regularFiles -ne 1) { throw 'Permanent removal was not reflected in usage.' }
            Secure-Gateway
            $proof.status = 'PASS'
        }
    }
}
