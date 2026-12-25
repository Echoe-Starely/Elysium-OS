function Invoke-PackagePlanReviewGate {
  param(
    [Parameter(Mandatory)][string]$EvidenceDirectory,
    [Parameter(Mandatory)][string]$ProjectRoot,
    [Parameter(Mandatory)][string]$Cookie,
    [Parameter(Mandatory)][string]$Csrf,
    [Parameter(Mandatory)][string]$DefaultCookie,
    [int]$Port=19085
  )
  $path='/api/v1/ecosystem/plan-review'
  $body='{"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":null}'
  $encoding=[Text.UTF8Encoding]::new($false)
  function Save-PlanReview($Response,[string]$Name,[int]$Status) {
    Assert-Status $Response $Status $Name
    [IO.File]::WriteAllText("$EvidenceDirectory/plan-review-$Name.json",$Response.Json,$encoding)
  }
  Assert-Status (Invoke-Http -Label 'plan-review-unauthenticated' -Path $path -Method POST -Body $body -Port $Port) 401 'Plan review authentication'
  $denied=Invoke-Http -Label 'plan-review-network-only' -Path $path -Method POST -Body $body -Cookie $DefaultCookie
  Assert-Status $denied 403 'Network permission cannot review a package plan'
  if($denied.Body.requiredCapability -ne 'package.write'){throw 'Wrong plan capability check'}
  [IO.File]::WriteAllText("$EvidenceDirectory/plan-review-network-only.json",$denied.Json,$encoding)
  Assert-Status (Invoke-Http -Label 'plan-review-missing-csrf' -Path $path -Method POST -Body $body -Cookie $Cookie -Port $Port) 403 'Plan review CSRF'
  Assert-Status (Invoke-Http -Label 'plan-review-cross-origin' -Path $path -Method POST -Body $body -Cookie $Cookie -Csrf $Csrf -Origin 'http://attacker.invalid' -Port $Port) 403 'Plan review origin'
  Assert-Status (Invoke-Http -Label 'plan-review-method' -Path $path -Cookie $Cookie -Port $Port) 405 'Plan review method'
  $forged='{"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":null,"plan":{"changes":[]}}'
  Assert-Status (Invoke-Http -Label 'plan-review-forged-plan' -Path $path -Method POST -Body $forged -Cookie $Cookie -Csrf $Csrf -Port $Port) 400 'Caller cannot submit Plan'
  $invalid='{"intent":{"action":"install","package":"libxtables12"},"expectedPlanId":"tx-invalid"}'
  Assert-Status (Invoke-Http -Label 'plan-review-invalid-id' -Path $path -Method POST -Body $invalid -Cookie $Cookie -Csrf $Csrf -Port $Port) 400 'Malformed comparison identity'
  Save-PlanReview (Invoke-Http -Label 'plan-review-preflight' -Path '/api/v1/ecosystem/preflight' -Method POST -Body '{"action":"install","package":"libxtables12"}' -Cookie $Cookie -Csrf $Csrf -Port $Port) 'preflight' 200
  $initial=Invoke-Http -Label 'plan-review-initial' -Path $path -Method POST -Body $body -Cookie $Cookie -Csrf $Csrf -Port $Port
  Save-PlanReview $initial 'initial' 200
  if($initial.Body.planId -notmatch '^tx-[a-f0-9]{64}$'){throw 'Missing actual solved plan identity'}
  $compare=@{intent=@{action='install';package='libxtables12'};expectedPlanId=$initial.Body.planId}|ConvertTo-Json -Compress
  Save-PlanReview (Invoke-Http -Label 'plan-review-repeat' -Path $path -Method POST -Body $compare -Cookie $Cookie -Csrf $Csrf -Port $Port) 'repeat' 200
  $worldSaved=$false
  try {
    # Explicit drift injection in the disposable guest only; the product still
    # runs the original offline simulator. Restore original contents in finally.
    $null=Invoke-Guest 'cp /etc/apk/world /root/package-authorization/plan-review-world.original'
    $worldSaved=$true
    $null=Invoke-Guest 'printf "\n" >> /etc/apk/world'
    Save-PlanReview (Invoke-Http -Label 'plan-review-state-changed' -Path $path -Method POST -Body $compare -Cookie $Cookie -Csrf $Csrf -Port $Port) 'state-changed' 409
  } finally {
    if($worldSaved){$null=Invoke-Guest 'cat /root/package-authorization/plan-review-world.original > /etc/apk/world'}
  }
  Save-PlanReview (Invoke-Http -Label 'plan-review-restored' -Path $path -Method POST -Body $compare -Cookie $Cookie -Csrf $Csrf -Port $Port) 'restored' 200
  $blocked='{"intent":{"action":"remove","package":"dropbear"},"expectedPlanId":null}'
  Save-PlanReview (Invoke-Http -Label 'plan-review-blocked' -Path $path -Method POST -Body $blocked -Cookie $Cookie -Csrf $Csrf -Port $Port) 'blocked' 200
  $contract=(& node (Join-Path $ProjectRoot 'tests/Validate-PackagePlanReview.mjs') $EvidenceDirectory) -join "`n"
  if($LASTEXITCODE -ne 0){throw 'Actual plan review contract or independent identity failed'}
  [IO.File]::WriteAllText("$EvidenceDirectory/plan-review-contract.json",$contract,$encoding)
  $probe=Join-Path $ProjectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-reviewed-preparation-probe'
  Send-GuestFile $probe '/root/package-reviewed-preparation-probe-bin'
  $null=Invoke-Guest 'chmod 700 /root/package-reviewed-preparation-probe-bin'
  $probeHash=(Get-FileHash -LiteralPath $probe -Algorithm SHA256).Hash.ToLowerInvariant()
  if((Invoke-Guest 'sha256sum /root/package-reviewed-preparation-probe-bin | cut -d" " -f1') -ne $probeHash){throw 'Reviewed preparation probe differs'}
  $reviewedId=$initial.Body.planId
  $prepared=Invoke-Guest "/root/package-reviewed-preparation-probe-bin prepare /root/package-reviewed-preparation $reviewedId"
  [IO.File]::WriteAllText("$EvidenceDirectory/reviewed-preparation.json",$prepared,$encoding)
  $proof=$prepared|ConvertFrom-Json
  if($proof.status -ne 'PASS' -or $proof.planId -ne $reviewedId -or $proof.checks.Count -ne 8 -or $proof.canExecute -ne $false -or $proof.packageMutation -ne $false){throw 'Reviewed preparation evidence invalid'}
  return $contract|ConvertFrom-Json
}
