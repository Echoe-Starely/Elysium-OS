[CmdletBinding()]
param([switch]$WithQemuProcessGuard)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$out = Join-Path $repo ('.tmp/qemu-matrix-qa-' + (Get-Date -Format yyyyMMdd-HHmmss) + '-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($out) | Out-Null
$pwsh = (Get-Process -Id $PID).Path
$rows = [Collections.Generic.List[object]]::new()
function Assert-QA([bool]$Value, [string]$Message) { if (!$Value) { throw $Message } }
function Write-Fixture([string]$Root, [string]$Name, [string]$Text) {
  $path = Join-Path $Root $Name
  [IO.Directory]::CreateDirectory((Split-Path -Parent $path)) | Out-Null
  [IO.File]::WriteAllText($path, $Text, [Text.UTF8Encoding]::new($false))
}
function Read-QA([string]$Path) { Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -AsHashtable }
function Hash-QA([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
$driverBody = @'
$r=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$control=Get-Content (Join-Path $r '.tmp/control.json') -Raw|ConvertFrom-Json -AsHashtable
$countPath=Join-Path $r '.tmp/counter.txt'
$number=if(Test-Path $countPath){1+[int](Get-Content $countPath)}else{1}
[IO.File]::WriteAllText($countPath,[string]$number)
$kind=if($MyInvocation.MyCommand.Name -eq 'Test-QemuPackageIsolation.ps1'){'isolation'}else{'inventory'}
$id='package-'+$kind+'-20000101-'+('{0:D6}' -f $number)
$e=Join-Path $r ('.tmp/qemu/evidence/'+$id)
[IO.Directory]::CreateDirectory($e)|Out-Null
[IO.File]::WriteAllText((Join-Path $e 'fixture.raw'),'interrupted fixture bytes; never a guest disk')
[IO.File]::AppendAllText((Join-Path $r '.tmp/invocations.jsonl'),((@{kind=$kind;parameters=$PSBoundParameters}|ConvertTo-Json -Depth 8 -Compress)+"`n"))
if($control.action -eq 'sleep'){[IO.File]::WriteAllText((Join-Path $r '.tmp/stalled'),'ready');Start-Sleep -Seconds 60}
$hash={param($p)(Get-FileHash -LiteralPath (Join-Path $r $p) -Algorithm SHA256).Hash.ToLowerInvariant()}
$main=&$hash 'target/x86_64-unknown-linux-musl/release/elysiumd'
$image=&$hash '.tmp/qemu/images/fixture.img'
$status=if($control.action -eq 'fail'){'FAILED'}else{'PASS'}
if($kind -eq 'inventory'){
 $result=@{status=$status;temporarySnapshot=$true;networksRestricted=$true;baseImageUnmodified=$true;baseImageHashBefore=$image;baseImageHashAfter=$image;binarySha256=$main;facts=@{serviceProbeSha256=(&$hash 'target/x86_64-unknown-linux-musl/release/examples/package-service-probe');backupTestBinarySha256=(&$hash 'target/x86_64-unknown-linux-musl/debug/deps/elysiumd-fixture')}}
 if($control.action -eq 'mismatch'){$result.binarySha256='0'*64}
}else{$result=@{status=$status;baseImageSha256Before=$image;baseImageSha256After=$image;probeSha256=(&$hash 'target/x86_64-unknown-linux-musl/release/examples/package-isolation-probe');facts=@{productStartupSha256=$main;fixedProductEntrypoints=$true}}}
[IO.File]::WriteAllText((Join-Path $e 'result.json'),($result|ConvertTo-Json -Depth 12))
if($control.action -eq 'ambiguous'){[IO.Directory]::CreateDirectory((Join-Path $r ('.tmp/qemu/evidence/package-'+$kind+'-20000101-009999')))|Out-Null}
if($control.action -eq 'change'){[IO.File]::WriteAllText((Join-Path $r 'crates/elysiumd/src/fixture.rs'),'changed during driver')}
if($control.action -eq 'dependency'){[IO.File]::WriteAllText((Join-Path $r 'vendor/tar/src/lib.rs'),'changed dependency during driver')}
if($control.action -eq 'fail'){throw 'Expected fixture driver failure'}
[pscustomobject]@{status='PASS';evidence=$e;fixturesOnly=$true}
'@
function New-Fixture([string]$Name, [string]$Action='pass') {
  $root = Join-Path $out $Name
  foreach ($name in @('PackageMatrix.psm1','Test-QemuPackageMatrix.ps1','Resolve-QemuRuntime.ps1','QemuArtifactBudget.ps1')) {
    $target = Join-Path $root ('Infrastructure/Qemu/' + $name)
    [IO.Directory]::CreateDirectory((Split-Path -Parent $target)) | Out-Null
    [IO.File]::Copy((Join-Path $repo ('Infrastructure/Qemu/'+$name)), $target)
  }
  foreach ($name in @('Cargo.toml','Cargo.lock','crates/elysiumd/src/fixture.rs','vendor/tar/Cargo.toml','vendor/tar/src/lib.rs','tests/README.md','.tmp/openwrt-dependencies/multi-uplink/fixture.adb')) { Write-Fixture $root $name 'fixturesOnly; no real product or guest execution' }
  foreach ($name in @('.tmp/openwrt-artifacts/x86_64/elysiumd','target/x86_64-unknown-linux-musl/release/elysiumd','target/x86_64-unknown-linux-musl/release/examples/package-service-probe','target/x86_64-unknown-linux-musl/release/examples/package-isolation-probe','target/x86_64-unknown-linux-musl/debug/deps/elysiumd-fixture','.tmp/qemu/images/fixture.img','.tmp/qemu/runtime/qemu-system-x86_64.exe','.tmp/qemu/runtime/qemu-img.exe','.tmp/qemu/runtime/share/edk2-x86_64-code.fd')) { Write-Fixture $root $name 'inert fixture bytes, never executed' }
  Write-Fixture $root 'Infrastructure/Qemu/m0-n5105.json' '{"profile":"../../platform/openwrt/profiles/fixture.json","disk":{"artifact":"qemuSmoke"}}'
  Write-Fixture $root 'platform/openwrt/profiles/fixture.json' '{"buildBaseline":{"artifacts":{"qemuSmoke":{"filename":"fixture.img.gz"}}}}'
  Write-Fixture $root '.tmp/control.json' (@{action=$Action}|ConvertTo-Json -Compress)
  $inventory='param([string]$RuntimePath,[switch]$ValidatePreflight,[switch]$ValidateJournal,[switch]$ValidateArtifacts,[switch]$ValidateConfiguredLaunch,[string]$BackupTestBinaryPath,[switch]$ValidateConfiguredUpgrade,[string]$ConfiguredFault,[string]$ConfiguredHookFault)'
  $isolation='param([string]$RuntimePath,[switch]$ValidateCandidate,[switch]$ValidateRemoval,[switch]$ValidateRemovalRecovery,[switch]$CandidatePowerCut,[switch]$ValidateServices,[switch]$ValidateOwnedCandidate,[switch]$ValidateDurableCandidate,[switch]$ValidateReservedStorage,[switch]$ValidateFixedProductEntry)'
  Write-Fixture $root 'Infrastructure/Qemu/Test-QemuPackageInventory.ps1' ($inventory+"`n"+$driverBody)
  Write-Fixture $root 'Infrastructure/Qemu/Test-QemuPackageIsolation.ps1' ($isolation+"`n"+$driverBody)
  Write-Fixture $root 'Invoke-Fixture.ps1' 'param([string]$Request) $argsForTool=Get-Content -LiteralPath $Request -Raw|ConvertFrom-Json -AsHashtable; $global:LASTEXITCODE=0; & (Join-Path $PSScriptRoot "Infrastructure/Qemu/Test-QemuPackageMatrix.ps1") @argsForTool; exit $LASTEXITCODE'
  return $root
}
function New-Arguments([string]$Root, [object[]]$Cases=@('sigsys')) {
  @{BackupTestBinaryPath='target/x86_64-unknown-linux-musl/debug/deps/elysiumd-fixture';RuntimePath=(Join-Path $Root '.tmp/qemu/runtime');Cases=$Cases}
}
function Start-Fixture([string]$Root, [hashtable]$Arguments) {
  $id = [guid]::NewGuid().ToString('N')
  $request = Join-Path $Root ('.tmp/request-'+$id+'.json')
  [IO.File]::WriteAllText($request, ($Arguments|ConvertTo-Json -Depth 8))
  $info = [Diagnostics.ProcessStartInfo]::new($pwsh)
  $info.WorkingDirectory=$Root; $info.UseShellExecute=$false; $info.CreateNoWindow=$true
  $info.RedirectStandardOutput=$true; $info.RedirectStandardError=$true
  foreach ($arg in @('-NoProfile','-NonInteractive','-File',(Join-Path $Root 'Invoke-Fixture.ps1'),'-Request',$request)) { $info.ArgumentList.Add($arg) }
  $process = [Diagnostics.Process]::Start($info)
  return @{process=$process;stdout=$process.StandardOutput.ReadToEndAsync();stderr=$process.StandardError.ReadToEndAsync();prefix=(Join-Path $Root ('.tmp/qa-'+$id))}
}
function Finish-Fixture([hashtable]$Run) {
  $p=$Run.process
  if (!$p.WaitForExit(20000)) { $p.Kill($true); $p.WaitForExit(); throw 'Fixture controller timed out.' }
  $stdout=$Run.stdout.GetAwaiter().GetResult(); $stderr=$Run.stderr.GetAwaiter().GetResult()
  [IO.File]::WriteAllText(($Run.prefix+'.stdout.log'),$stdout)
  [IO.File]::WriteAllText(($Run.prefix+'.stderr.log'),$stderr)
  $code=$p.ExitCode; $p.Dispose()
  return @{code=$code;json=($stdout.Trim()|ConvertFrom-Json -AsHashtable);stdout=$stdout;stderr=$stderr}
}
function Invoke-Fixture([string]$Root, [hashtable]$Arguments) { Finish-Fixture (Start-Fixture $Root $Arguments) }
function Add-QA([string]$Name) { $rows.Add(@{case=$Name;status='PASS';fixturesOnly=$true}) }
function Get-Invocations([string]$Root) {
  $path=Join-Path $Root '.tmp/invocations.jsonl'
  if(Test-Path $path){Get-Content $path|ForEach-Object {$_|ConvertFrom-Json -AsHashtable}}
}
try {
  $all=New-Fixture 'all-recipes'
  $argsAll=New-Arguments $all; $argsAll.Remove('Cases')
  $done=Invoke-Fixture $all $argsAll
  Assert-QA ($done.code -eq 0 -and $done.json.status -ceq 'PASS' -and $done.json.passed -eq 10) 'All fixed recipes must pass.'
  $queue=$done.json.queuePath; $state=Read-QA (Join-Path $queue 'state.json')
  $calls=@(Get-Invocations $all); Assert-QA ($calls.Count -eq 10) 'Every fixed recipe must run once.'
  Assert-QA ($calls[0].parameters.ConfiguredHookFault -ceq 'sigsys' -and $calls[1].parameters.ConfiguredHookFault -ceq 'traceOutput' -and $calls[2].parameters.ConfiguredHookFault -ceq 'outputLimit' -and $calls[3].parameters.ConfiguredHookFault -ceq 'nativeTimeout' -and $calls[4].parameters.ConfiguredHookFault -ceq 'memoryOom' -and $calls[5].parameters.ConfiguredHookFault -ceq 'postCommit') 'Hook recipes changed.'
  Assert-QA ($calls[6].parameters.ValidateConfiguredUpgrade.IsPresent -and $calls[8].parameters.ConfiguredFault -ceq 'worker' -and $calls[9].parameters.ValidateRemovalRecovery.IsPresent -and $calls[9].parameters.CandidatePowerCut.IsPresent -and $calls[9].parameters.ValidateFixedProductEntry.IsPresent) 'Upgrade/removal recipes changed.'
  foreach($call in $calls){Assert-QA (!$call.parameters.Contains('TimeoutSeconds')) 'Queue must not override original deadlines.'}
  Add-QA 'ten-original-recipes-without-limit-overrides'
  $before=Hash-QA (Join-Path $queue 'state.json')
  $again=Invoke-Fixture $all @{ResumePath=$queue}
  Assert-QA ($again.code -eq 0 -and $again.json.inputsVerifiedThisInvocation -and $again.json.attempts -eq 10 -and @(Get-Invocations $all).Count -eq 10 -and (Hash-QA (Join-Path $queue 'state.json')) -ceq $before) 'Resume must only verify and skip original PASS attempts.'
  Add-QA 'passed-receipts-verified-without-rerun-or-state-rewrite'
  $inspect=Invoke-Fixture $all @{ResumePath=$queue;Inspect=$true}
  Assert-QA ($inspect.code -eq 0 -and $inspect.json.status -ceq 'INSPECTED' -and !$inspect.json.inputsVerifiedThisInvocation -and (Hash-QA (Join-Path $queue 'state.json')) -ceq $before) 'Inspect must remain read-only and label unverified current inputs.'
  Add-QA 'read-only-inspection-distinguishes-saved-status'

  foreach($mode in @('fail','ambiguous','change','dependency','mismatch')){
    $f=New-Fixture ('refuse-'+$mode) $mode
    $result=Invoke-Fixture $f (New-Arguments $f @('sigsys','install'))
    Assert-QA ($result.code -eq 1 -and $result.json.status -ceq 'FAIL') "Expected queue failure: $mode"
    $s=Read-QA (Join-Path $result.json.queuePath 'state.json')
    Assert-QA ($s.attempts.Count -eq 1 -and $s.attempts[0].status -ceq 'FAIL' -and @(Get-Invocations $f).Count -eq 1) 'Failure must stop before the second recipe.'
    Assert-QA (Test-Path (Join-Path $result.json.queuePath $s.attempts[0].log)) 'Original failed log must remain.'
    if($mode -ceq 'change'){Assert-QA ((Get-Content (Join-Path $result.json.queuePath 'frozen/crates/elysiumd/src/fixture.rs') -Raw) -cne 'changed during driver') 'Original source snapshot must remain.'}
    if($mode -ceq 'dependency'){Assert-QA ((Get-Content (Join-Path $result.json.queuePath 'frozen/vendor/tar/src/lib.rs') -Raw) -cne 'changed dependency during driver') 'Original dependency snapshot must remain.'}
    Add-QA ('preserved-and-stopped-'+$mode)
    if($mode -ceq 'fail'){
      $retry=Invoke-Fixture $f @{ResumePath=$result.json.queuePath}
      Assert-QA ($retry.code -eq 1 -and $retry.json.status -ceq 'REFUSED' -and @(Get-Invocations $f).Count -eq 1) 'A failed queue cannot silently retry.'
      Add-QA 'failed-queue-cannot-be-silently-retried'
    }
  }
  foreach($mode in @('source','dependency','log','result','history','truncated-state')){
    $f=New-Fixture ('tamper-'+$mode)
    $first=Invoke-Fixture $f (New-Arguments $f)
    Assert-QA ($first.code -eq 0) 'Tamper control must pass first.'
    $q=$first.json.queuePath; $s=Read-QA (Join-Path $q 'state.json')
    $target=switch($mode){
      'source'{Join-Path $f 'crates/elysiumd/src/fixture.rs'}
      'dependency'{Join-Path $f 'vendor/tar/src/lib.rs'}
      'log'{Join-Path $q $s.attempts[0].log}
      'result'{Join-Path $f ('.tmp/qemu/evidence/'+$s.attempts[0].evidence+'/result.json')}
      'history'{Join-Path $q ('history/{0:D6}.json' -f [int]$s.revision)}
      'truncated-state'{Join-Path $q 'state.json'}
    }
    [IO.File]::Copy($target,(Join-Path $f ('.tmp/before-'+$mode+'.bin')))
    if($mode -ceq 'truncated-state'){[IO.File]::WriteAllText($target,'{"schemaVersion":')}else{[IO.File]::AppendAllText($target,"`n ")}
    $retry=Invoke-Fixture $f @{ResumePath=$q}
    Assert-QA ($retry.code -eq 1 -and $retry.json.status -ceq 'REFUSED' -and @(Get-Invocations $f).Count -eq 1) "Changed $mode must not be accepted or rerun."
    Add-QA ('changed-'+$mode+'-refused-without-execution')
  }
  $f=New-Fixture 'interrupted-and-locked' 'sleep'
  $running=Start-Fixture $f (New-Arguments $f)
  try{
    $deadline=(Get-Date).AddSeconds(15)
    while(!(Test-Path (Join-Path $f '.tmp/stalled'))){if($running.process.HasExited -or (Get-Date) -ge $deadline){throw 'Fixture driver did not reach its running marker.'};Start-Sleep -Milliseconds 50}
    $q=(Get-ChildItem (Join-Path $f '.tmp/qemu/package-matrix') -Directory|Select-Object -First 1).FullName
    $old=Read-QA (Join-Path $q 'state.json'); Assert-QA ($old.attempts[0].status -ceq 'running') 'Running must be durable before invoking the driver.'
    $locked=Invoke-Fixture $f @{ResumePath=$q}
    Assert-QA ($locked.code -eq 1 -and $locked.json.status -ceq 'REFUSED') 'A second controller must not acquire the role lock.'
    Add-QA 'live-controller-lock-refuses-second-owner'
  }finally{if(!$running.process.HasExited){$running.process.Kill($true);$running.process.WaitForExit()}}
  $running.stdout.GetAwaiter().GetResult()|Set-Content ($running.prefix+'.stdout.log')
  $running.stderr.GetAwaiter().GetResult()|Set-Content ($running.prefix+'.stderr.log')
  $running.process.Dispose()
  $originalLogHash=Hash-QA (Join-Path $q $old.attempts[0].log)
  $originalImage=(Get-ChildItem (Join-Path $f '.tmp/qemu/evidence') -Recurse -Filter fixture.raw|Select-Object -First 1).FullName
  $originalImageHash=Hash-QA $originalImage
  Write-Fixture $q 'history/000099.json' 'orphan revision retained after a simulated interrupted publication'
  $orphanHash=Hash-QA (Join-Path $q 'history/000099.json')
  Write-Fixture $f '.tmp/control.json' '{"action":"pass"}'
  $continued=Invoke-Fixture $f @{ResumePath=$q}
  Assert-QA ($continued.code -eq 0 -and $continued.json.status -ceq 'PASS') 'Stale running attempt must resume with a fresh driver.'
  $after=Read-QA (Join-Path $q 'state.json')
  Assert-QA ($after.attempts.Count -eq 2 -and $after.attempts[0].status -ceq 'interrupted' -and $after.attempts[1].status -ceq 'PASS' -and $after.attempts[0].log -cne $after.attempts[1].log) 'Interrupted attempt must not be relabelled or have its log reused.'
  Assert-QA ((Hash-QA (Join-Path $q $old.attempts[0].log)) -ceq $originalLogHash -and (Hash-QA $originalImage) -ceq $originalImageHash) 'Original interrupted evidence must remain byte-identical.'
  Add-QA 'stale-running-preserved-and-fresh-attempt-passes'
  Assert-QA ((Hash-QA (Join-Path $q 'history/000099.json')) -ceq $orphanHash -and $after.revision -gt 99) 'Orphan history cannot be overwritten or treated as committed state.'
  Add-QA 'orphan-revision-preserved-with-new-history-number'

  $f=New-Fixture 'invalid-selection'
  $duplicate=Invoke-Fixture $f (New-Arguments $f @('sigsys','sigsys'))
  Assert-QA ($duplicate.code -eq 1 -and $duplicate.json.status -ceq 'REFUSED' -and @(Get-Invocations $f).Count -eq 0) 'Duplicate recipes must refuse before invoking a driver.'
  Add-QA 'duplicate-recipes-refused-before-execution'
  $escaped=Invoke-Fixture $f @{ResumePath=(Join-Path $f 'outside')}
  Assert-QA ($escaped.code -eq 1 -and $escaped.json.status -ceq 'REFUSED' -and !(Test-Path (Join-Path $f 'outside'))) 'Escaped resume path cannot be read or created.'
  Add-QA 'resume-path-escape-refused'
  $outside=Join-Path $f 'outside-owned-fixture'; [IO.Directory]::CreateDirectory($outside)|Out-Null
  Write-Fixture $outside 'marker' 'unchanged'
  $junction=Join-Path $f '.tmp/qemu/package-matrix/junction'
  New-Item -ItemType Junction -Path $junction -Target $outside|Out-Null
  $linked=Invoke-Fixture $f @{ResumePath=$junction}
  Assert-QA ($linked.code -eq 1 -and $linked.json.status -ceq 'REFUSED' -and (Get-Content (Join-Path $outside 'marker') -Raw) -ceq 'unchanged') 'Reparse resume roots must refuse.'
  Add-QA 'reparse-resume-path-refused'
  if($WithQemuProcessGuard){
    $runtime=& (Join-Path $repo 'Infrastructure/Qemu/Resolve-QemuRuntime.ps1')
    $info=[Diagnostics.ProcessStartInfo]::new($runtime.Qemu);$info.UseShellExecute=$false;$info.CreateNoWindow=$true
    foreach($arg in @('-machine','none','-S','-nodefaults','-display','none','-monitor','none','-serial','none','-m','16')){$info.ArgumentList.Add($arg)}
    $owned=[Diagnostics.Process]::Start($info)
    try{
      Start-Sleep -Milliseconds 500
      Assert-QA (!$owned.HasExited) 'Owned no-disk/no-network QEMU process must remain alive for the guard check.'
      $f=New-Fixture 'active-qemu'
      $blocked=Invoke-Fixture $f (New-Arguments $f)
      Assert-QA ($blocked.code -eq 1 -and $blocked.json.status -ceq 'REFUSED' -and $blocked.json.error.Contains('QEMU process is active') -and @(Get-Invocations $f).Count -eq 0 -and !$owned.HasExited) 'Active QEMU must block without signalling it.'
      $rows.Add(@{case='active-qemu-refused-without-signalling';status='PASS';fixturesOnly=$false;scope='ownedPausedQemuProcessOnly';guestDisks=0;guestNetworks=0})
    }finally{if(!$owned.HasExited){$owned.Kill();$owned.WaitForExit()};$owned.Dispose()}
  }
  $result=@{status='PASS';scope='matrixControllerFixturesAndOptionalOwnedProcessOnly';evidence=$out;checks=$rows.Count;cases=@($rows.ToArray());productQemuGroupsExecuted=0;canExecute=$false}
}catch{
  $result=@{status='FAIL';scope='matrixControllerFixturesAndOptionalOwnedProcessOnly';evidence=$out;checks=$rows.Count;cases=@($rows.ToArray());error=($_|Out-String);productQemuGroupsExecuted=0;canExecute=$false}
}
[IO.File]::WriteAllText((Join-Path $out 'result.json'),($result|ConvertTo-Json -Depth 12))
$result|ConvertTo-Json -Depth 12 -Compress
if($result.status -ne 'PASS'){exit 1}
