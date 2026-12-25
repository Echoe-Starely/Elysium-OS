# Runs only inside Test-QemuPackageInventory's disposable guest, reusing its
# verified product, SSH transport and authenticated HTTP helper.
function Invoke-PackageOperationHistoryGate {
  param(
    [Parameter(Mandatory)][ValidateSet('beforeReboot','afterReboot')][string]$Phase,
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ProjectRoot
  )
  $encoding = [Text.UTF8Encoding]::new($false)
  function History-Login([string]$Label) {
    $response = Invoke-Http -Label $Label -Port 19084 -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
    Assert-Status $response 200 $Label
    return $response
  }
  function Read-History([string]$Label, $Session) {
    $response = Invoke-Http -Label $Label -Port 19084 -Path '/api/v1/ecosystem/transactions' -Cookie $Session.Cookie
    Assert-Status $response 200 $Label
    if ($response.Body.schemaVersion -ne 1 -or $response.Body.readOnly -ne $true -or $response.Body.canExecute -ne $false -or @($response.Body.operations).Count -ne 2) { throw "Operation history invalid: $Label" }
    [IO.File]::WriteAllText("$EvidenceDirectory/$Label.json", $response.Json, $encoding)
  }
  function Confirm-HistoryServer([string]$Label) {
    Receive-GuestFile '/root/package-operation-history-fixture/server.log' "$EvidenceDirectory/$Label-server.log"
    $null = Invoke-Guest 'kill -0 $(cat /root/package-operation-history-fixture/server.pid) 2>/dev/null || { cat /root/package-operation-history-fixture/server.log >&2; exit 1; }'
  }
  # Exercise the identical transport setup before and after reboot. Use the
  # baseline's existing ls/chmod utilities; the frozen image has no stat applet.
  $transport = Invoke-Guest 'if [ ! -e /tmp/package-review ]; then mkdir -m 700 /tmp/package-review; fi; test -d /tmp/package-review && test ! -L /tmp/package-review && chmod 700 /tmp/package-review && ls -ldn /tmp/package-review'
  $metadata = $transport -split '\s+'
  if ($metadata.Count -lt 4 -or $metadata[0] -ne 'drwx------' -or $metadata[2] -ne '0' -or $metadata[3] -ne '0') { throw 'HTTP transport is not private and root-owned.' }
  [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-$Phase-transport.txt", $transport, $encoding)
  if ($Phase -eq 'beforeReboot') {
    Receive-GuestFile '/root/package-installed-probe/plan.json' "$EvidenceDirectory/operation-history-plan.json"
    $null = Invoke-Guest 'mkdir -m 700 /root/package-operation-history-fixture; cp /tmp/package-review/elysiumd /root/package-operation-history-fixture/elysiumd; cp /tmp/package-review/admin.json /root/package-operation-history-fixture/admin.json; chmod 600 /root/package-operation-history-fixture/admin.json'
    $expected = (Get-FileHash -LiteralPath (Join-Path $ProjectRoot '.tmp/openwrt-artifacts/x86_64/elysiumd') -Algorithm SHA256).Hash.ToLowerInvariant()
    if ((Invoke-Guest 'sha256sum /root/package-operation-history-fixture/elysiumd | cut -d" " -f1') -ne $expected) { throw 'History gate product identity differs.' }
    $seed = Invoke-Guest '/root/package-coordinator-probe-bin seed-startup /root/package-operation-history /root/package-installed-probe'
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-seed.json", $seed, $encoding)
    $script = @'
#!/bin/sh
case "${ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY-}" in
  '') unset ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY ;;
  1) ;;
  *) echo 'unsupported workload recovery fixture setting' >&2; exit 2 ;;
esac
ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/root/package-operation-history-fixture/admin.json ELYSIUMD_PACKAGE_JOURNAL_ROOT=/root/package-operation-history ELYSIUMD_BIND=127.0.0.1:19084 /root/package-operation-history-fixture/elysiumd > /root/package-operation-history-fixture/server.log 2>&1 < /dev/null &
echo $! > /root/package-operation-history-fixture/server.pid
'@
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-server.sh", $script.Replace("`r",'')+"`n", $encoding)
    Send-GuestFile "$EvidenceDirectory/operation-history-server.sh" '/root/package-operation-history-fixture/server.sh'
    $null = Invoke-Guest 'sh /root/package-operation-history-fixture/server.sh'
    Start-Sleep -Seconds 1
    Confirm-HistoryServer 'operation-history-startup'
    Assert-Status (Invoke-Http -Label 'operation-history-unauthenticated' -Port 19084 -Path '/api/v1/ecosystem/transactions') 401 'Operation history requires login'
    $session = History-Login 'operation-history-login'
    Read-History 'operation-history-startup' $session
    $history = Invoke-Guest 'find /root/package-operation-history -type f -exec sha256sum {} \; | sort'
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-journal-before.txt", $history, $encoding)
    foreach ($method in @('POST','PUT','DELETE')) {
      Assert-Status (Invoke-Http -Label "operation-history-refuse-$method" -Port 19084 -Path '/api/v1/ecosystem/transactions' -Method $method -Body '{}' -Cookie $session.Cookie -Csrf $session.Body.csrfToken) 405 'Operation history is read only'
    }
    $null = Invoke-Guest 'kill $(cat /root/package-operation-history-fixture/server.pid); sleep 1; sh /root/package-operation-history-fixture/server.sh'
    Start-Sleep -Seconds 1
    Confirm-HistoryServer 'operation-history-restart'
    $session = History-Login 'operation-history-restart-login'
    Read-History 'operation-history-restart' $session
    # The same real HTTP endpoint must also use complete kernel ownership checks
    # when explicitly configured for workload recovery.
    $null = Invoke-Guest 'kill $(cat /root/package-operation-history-fixture/server.pid); sleep 1; ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY=1 sh /root/package-operation-history-fixture/server.sh'
    Start-Sleep -Seconds 1
    Confirm-HistoryServer 'operation-history-quiescent'
    $session = History-Login 'operation-history-quiescent-login'
    Read-History 'operation-history-quiescent' $session
    $null = Invoke-Guest 'mkdir /sys/fs/cgroup/elysium-packages/operation-history-unknown'
    $unknown = Invoke-Http -Label 'operation-history-unknown-workload' -Port 19084 -Path '/api/v1/ecosystem/transactions' -Cookie $session.Cookie
    Assert-Status $unknown 503 'Unknown workload blocks all history'
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-unknown-workload.json", $unknown.Json, $encoding)
    $null = Invoke-Guest 'test -d /sys/fs/cgroup/elysium-packages/operation-history-unknown; rmdir /sys/fs/cgroup/elysium-packages/operation-history-unknown; printf partial > /root/package-operation-history/unfinished'
    $corrupt = Invoke-Http -Label 'operation-history-corrupt' -Port 19084 -Path '/api/v1/ecosystem/transactions' -Cookie $session.Cookie
    Assert-Status $corrupt 503 'Corrupt history blocks the complete list'
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-corrupt.json", $corrupt.Json, $encoding)
    $null = Invoke-Guest 'test "$(cat /root/package-operation-history/unfinished)" = partial; rm /root/package-operation-history/unfinished'
    Read-History 'operation-history-after-refusals' $session
    $after = Invoke-Guest 'find /root/package-operation-history -type f -exec sha256sum {} \; | sort'
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-journal-after.txt", $after, $encoding)
    if ($after -ne $history) { throw 'Observational history requests changed durable records.' }
  } else {
    $null = Invoke-Guest 'ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY=1 sh /root/package-operation-history-fixture/server.sh'
    Start-Sleep -Seconds 1
    Confirm-HistoryServer 'operation-history-reboot'
    $session = History-Login 'operation-history-reboot-login'
    Read-History 'operation-history-reboot' $session
    $after = Invoke-Guest 'find /root/package-operation-history -type f -exec sha256sum {} \; | sort'
    [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-journal-reboot.txt", $after, $encoding)
    if ($after -ne [IO.File]::ReadAllText("$EvidenceDirectory/operation-history-journal-before.txt")) { throw 'Reboot history observation changed terminal records.' }
  }
  $contract = (& node (Join-Path $ProjectRoot 'tests/Validate-PackageOperationHistory.mjs') $EvidenceDirectory $Phase) -join "`n"
  if ($LASTEXITCODE -ne 0) { throw 'Actual operation history violates its public contract or seeded plan.' }
  [IO.File]::WriteAllText("$EvidenceDirectory/operation-history-$Phase-contract.json", $contract, $encoding)
  return ($contract | ConvertFrom-Json)
}
