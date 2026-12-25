function Invoke-PackageAuthorizationGate {
  param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$DefaultCookie
  )
  $encoding=[Text.UTF8Encoding]::new($false)
  function Check-AuthorizationSession($Response,[string]$Profile,[string]$Label) {
    Assert-Status $Response 200 $Label
    # Validate the actual session through stdin. Persist only the capability
    # projection and payload digest, never a reusable cookie or CSRF token.
    $proof=($Response.Json | & node (Join-Path $ProjectRoot 'tests/Validate-PackageAuthorization.mjs') $Profile) -join "`n"
    if($LASTEXITCODE -ne 0){throw "Session capability contract failed: $Label"}
    [IO.File]::WriteAllText("$EvidenceDirectory/$Label.json",$proof,$encoding)
  }
  $default=Invoke-Http -Label 'package-authorization-default-session' -Path '/api/v1/auth/session' -Cookie $DefaultCookie
  Check-AuthorizationSession $default 'default' 'package-authorization-default-session'
  $forged=Invoke-Http -Label 'package-authorization-forged-login' -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01","capabilities":["package.write"]}' -Csrf 'login-origin'
  Assert-Status $forged 401 'Client login fields cannot request capabilities'
  if($forged.Body.error -ne 'invalid_credentials' -or $forged.Cookie){throw 'Malformed login unexpectedly created a session'}
  [IO.File]::WriteAllText("$EvidenceDirectory/package-authorization-forged-login.json",'{"status":"PASS","clientCapabilityRejected":true,"httpStatus":401}',$encoding)

  $temporaryCredential=Join-Path $EvidenceDirectory 'package-authorization-credential.tmp'
  $started=$false
  try {
    $credential=(Invoke-Guest 'cat /tmp/package-review/admin.json')|ConvertFrom-Json
    $credential.capabilities=@('system.read','package.write')
    [IO.File]::WriteAllText($temporaryCredential,($credential|ConvertTo-Json -Depth 5),$encoding)
    $hash=(Get-FileHash -LiteralPath $temporaryCredential -Algorithm SHA256).Hash.ToLowerInvariant()
    $null=Invoke-Guest 'mkdir -m 700 /root/package-authorization; cp /tmp/package-review/elysiumd /root/package-authorization/elysiumd'
    Send-GuestFile $temporaryCredential '/root/package-authorization/admin.json'
    $null=Invoke-Guest 'chmod 600 /root/package-authorization/admin.json'
    if((Invoke-Guest 'sha256sum /root/package-authorization/admin.json | cut -d" " -f1') -ne $hash){throw 'Scoped credential upload differs'}
    $script=@'
#!/bin/sh
unset ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY ELYSIUMD_PACKAGE_JOURNAL_ROOT
ELYSIUMD_SOURCE=openwrt ELYSIUMD_AUTH_CREDENTIAL=/root/package-authorization/admin.json ELYSIUMD_BIND=127.0.0.1:19085 /root/package-authorization/elysiumd > /root/package-authorization/server.log 2>&1 < /dev/null &
echo $! > /root/package-authorization/server.pid
'@
    [IO.File]::WriteAllText("$EvidenceDirectory/package-authorization-server.sh",$script.Replace("`r",'')+"`n",$encoding)
    Send-GuestFile "$EvidenceDirectory/package-authorization-server.sh" '/root/package-authorization/server.sh'
    $null=Invoke-Guest 'sh /root/package-authorization/server.sh'
    $started=$true
    Start-Sleep -Seconds 1
    Receive-GuestFile '/root/package-authorization/server.log' "$EvidenceDirectory/package-authorization-server.log"
    $null=Invoke-Guest 'kill -0 $(cat /root/package-authorization/server.pid)'
    $login=Invoke-Http -Label 'package-authorization-scoped-login' -Port 19085 -Path '/api/v1/auth/login' -Method POST -Body '{"username":"Elysium","password":"isolated-test-password-01"}' -Csrf 'login-origin'
    Check-AuthorizationSession $login 'package' 'package-authorization-scoped-login'
    $session=Invoke-Http -Label 'package-authorization-scoped-session' -Port 19085 -Path '/api/v1/auth/session' -Cookie $login.Cookie
    Check-AuthorizationSession $session 'package' 'package-authorization-scoped-session'
    $denied=Invoke-Http -Label 'package-authorization-network-denied' -Port 19085 -Path '/api/v1/network/change' -Method POST -Body '{}' -Cookie $login.Cookie -Csrf $login.Body.csrfToken
    Assert-Status $denied 403 'Package authority must not imply network authority'
    if($denied.Body.requiredCapability -ne 'network.write'){throw 'Wrong scoped permission rejection'}
    [IO.File]::WriteAllText("$EvidenceDirectory/package-authorization-network-denied.json",$denied.Json,$encoding)
    Assert-Status (Invoke-Http -Label 'package-authorization-read-inventory' -Port 19085 -Cookie $login.Cookie) 200 'Explicit system read retained'
    $planReview=Invoke-PackagePlanReviewGate -EvidenceDirectory $EvidenceDirectory -ProjectRoot $ProjectRoot -Cookie $login.Cookie -Csrf $login.Body.csrfToken -DefaultCookie $DefaultCookie
    $transportProbe=Join-Path $ProjectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-dispatch-transport-probe'
    Send-GuestFile $transportProbe '/root/package-authorization/dispatch-transport-probe'
    $transportHash=(Get-FileHash -LiteralPath $transportProbe -Algorithm SHA256).Hash.ToLowerInvariant()
    if((Invoke-Guest 'sha256sum /root/package-authorization/dispatch-transport-probe | cut -d" " -f1') -ne $transportHash){throw 'Dispatch transport probe upload differs'}
    $null=Invoke-Guest 'chmod 700 /root/package-authorization/dispatch-transport-probe'
    $transportId=(Get-Content "$EvidenceDirectory/plan-review-initial.json" -Raw|ConvertFrom-Json).planId
    $transportText=Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /root/package-authorization/dispatch-transport-probe $transportId"
    [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-transport.json",$transportText,$encoding)
    $transport=$transportText|ConvertFrom-Json
    if($transport.status -ne 'PASS' -or $transport.planId -ne $transportId -or $transport.scope -ne 'authenticatedProductReceiptOnly' -or $transport.canExecute -ne $false -or $transport.packageMutation -ne $false){throw 'Dispatch transport receipt proof invalid'}
    Assert-Status (Invoke-Http -Label 'package-authorization-logout' -Port 19085 -Path '/api/v1/auth/logout' -Method POST -Body '{}' -Cookie $login.Cookie -Csrf $login.Body.csrfToken) 200 'Scoped logout'
    Assert-Status (Invoke-Http -Label 'package-authorization-revoked-session' -Port 19085 -Cookie $login.Cookie) 401 'Scoped session revoked'
    $unit=Invoke-Guest '/tmp/package-backup-tests auth::tests::package_write_is_explicit_independent_and_revoked_with_the_session --exact --test-threads=1'
    if($unit -notmatch 'test result: ok\. 1 passed; 0 failed; 0 ignored;'){throw 'Actual kernel authorization primitive test failed'}
    [IO.File]::WriteAllText("$EvidenceDirectory/package-authorization-unit.txt",$unit,$encoding)
    $dispatch=Invoke-Guest '/tmp/package-backup-tests auth::tests::package_dispatch_ --test-threads=1'
    if($dispatch -notmatch 'test result: ok\. 8 passed; 0 failed; 0 ignored;'){throw 'Actual kernel package dispatch tests failed'}
    foreach($case in @('binds_original_intent_and_plan_without_refreshing_idle','requires_original_write_policy_and_exact_review_body','expiry_rollback_and_absolute_boundary_never_call_begin','logout_and_reissued_same_cookie_cannot_revive_old_grant','session_removal_capability_loss_and_generation_exhaustion_refuse','callback_failure_does_not_make_second_grant_or_refresh_session','serializes_initiation_with_real_concurrent_logout','initiates_real_child_and_releases_auth_before_child_wait')){
      if($dispatch -notmatch ([regex]::Escape("auth::tests::package_dispatch_$case")+' \.\.\. ok')){throw "Missing dispatch case: $case"}
    }
    [IO.File]::WriteAllText("$EvidenceDirectory/package-dispatch-unit.txt",$dispatch,$encoding)
    $transportUnit=Invoke-Guest '/tmp/package-backup-tests package_dispatch_transport::tests:: --test-threads=1'
    if($transportUnit -notmatch 'test result: ok\. 6 passed; 0 failed; 0 ignored;'){throw 'Dispatch transport actual-kernel unit tests failed'}
    [IO.File]::WriteAllText("$EvidenceDirectory/dispatch-transport-unit.txt",$transportUnit,$encoding)
    return [ordered]@{status='PASS';explicitPackageCapability=$true;defaultNotGranted=$true;clientCannotGrant=$true;networkAuthorityIndependent=$true;logoutRevoked=$true;actualKernelPolicyTests=1;actualKernelDispatchTests=8;actualKernelTransportTests=6;packageDispatchScope='internalLiveSessionInitiationOnly';transport=$transport;packageExecutionEndpoint=$false;planReview=$planReview}
  } finally {
    if(Test-Path -LiteralPath $temporaryCredential){Remove-Item -LiteralPath $temporaryCredential}
    if($started){$null=Invoke-Guest 'kill $(cat /root/package-authorization/server.pid) 2>/dev/null || true'}
  }
}
