[CmdletBinding()]
param(
  [string]$RuntimePath,
  [switch]$ValidateCandidate,
  [switch]$ValidateOwnedCandidate,
  [switch]$ValidateFixedProductEntry,
  [switch]$ValidateCoordinatorInterruption,
  [switch]$ValidateRemoval,
  [switch]$ValidateUpgrade,
  [switch]$ValidateUpgradeRecovery,
  [switch]$ValidateRemovalRecovery,
  [switch]$ValidatePersistence,
  [switch]$ValidateServices,
  [switch]$ValidateReservedStorage,
  [switch]$ValidateDurableCandidate,
  [switch]$ValidateRecovery,
  [switch]$ValidateInstallRecovery,
  [switch]$CandidatePowerCut,
  [switch]$DeferCandidateRecovery,
  [switch]$ValidateSupervisorInterruption,
  [switch]$TraceCandidate,
  [ValidateSet('none','postCommit','postCommitWorkerKill','storageFull','storageInodes')][string]$CandidateFault = 'none',
  [ValidateRange(30, 300)][int]$TimeoutSeconds = 120
)

$ErrorActionPreference = 'Stop'
if ($ValidateReservedStorage -and (!$ValidateCandidate -or (!$CandidatePowerCut -and !$ValidateCoordinatorInterruption) -or !($ValidateRecovery -or $ValidateInstallRecovery -or $ValidateUpgradeRecovery -or $ValidateRemovalRecovery -or $ValidatePersistence))) { throw 'Reserved storage validation requires a persistent candidate and forced termination.' }
if ($ValidateUpgradeRecovery -and (!$ValidateUpgrade -or !$CandidatePowerCut)) { throw 'Upgrade recovery requires upgrade and forced termination.' }
if ($ValidateUpgrade -and (!$ValidateCandidate -or $ValidateRemoval -or $ValidatePersistence -or $ValidateRecovery -or $CandidateFault -ne 'none')) { throw 'Upgrade requires a successful volatile candidate without removal/persistence/fault modes.' }
if ($ValidateRemovalRecovery -and (!$ValidateRemoval -or !$CandidatePowerCut)) { throw 'Removal recovery requires removal and forced termination.' }
$hasCandidateStore = $ValidatePersistence -or $ValidateRecovery -or $ValidateInstallRecovery -or $ValidateRemovalRecovery -or $ValidateUpgradeRecovery
$requiresRecovery = $ValidateRecovery -or $ValidateInstallRecovery -or $ValidateRemovalRecovery -or $ValidateUpgradeRecovery
$deferRestore = $DeferCandidateRecovery -or $ValidateInstallRecovery -or $ValidateRemovalRecovery -or $ValidateUpgradeRecovery
if ($ValidateRemoval -and (!$ValidateCandidate -or $CandidateFault -ne 'none' -or $ValidatePersistence -or $ValidateRecovery)) { throw 'Removal requires a successful volatile candidate and cannot combine with persistence/recovery.' }
if ($TraceCandidate -and !$ValidateCandidate) { throw 'TraceCandidate requires ValidateCandidate.' }
if ($CandidateFault -in @('storageFull','storageInodes') -and !$ValidateRecovery) { throw 'Storage capacity fault requires persistent recovery.' }
if ($CandidateFault -ne 'none' -and !$ValidateCandidate) { throw 'CandidateFault requires ValidateCandidate.' }
if ($ValidatePersistence -and (!$ValidateCandidate -or $CandidateFault -ne 'none')) { throw 'Persistence requires a successful candidate validation.' }
if ($ValidateServices -and !$hasCandidateStore) { throw 'Restored service validation requires candidate persistence or failure recovery.' }
if ($ValidateRecovery -and (!$ValidateCandidate -or $CandidateFault -eq 'none' -or $ValidatePersistence)) { throw 'Recovery requires an injected fault and cannot combine with successful-candidate persistence.' }
if ($DeferCandidateRecovery -and (!$ValidateRecovery -or !$CandidatePowerCut)) { throw 'Deferred recovery requires recovery validation and forced termination.' }
if ($CandidatePowerCut -and !$hasCandidateStore) { throw 'CandidatePowerCut requires persistence or recovery.' }
if ($ValidateDurableCandidate -and (!$ValidateCandidate -or (!$CandidatePowerCut -and !$ValidateCoordinatorInterruption) -or !$hasCandidateStore -or $CandidateFault -notin @('none','postCommit','postCommitWorkerKill'))) { throw 'Durable candidate validation requires successful execution or post-commit failure, persistent baseline and forced termination.' }
if ($CandidateFault -eq 'postCommitWorkerKill' -and (!$ValidateDurableCandidate -or !$ValidateRecovery -or !$ValidateReservedStorage)) { throw 'Worker interruption requires registered durable candidate and recovery baseline.' }
if ($ValidateSupervisorInterruption -and ($CandidateFault -ne 'postCommitWorkerKill' -or !$ValidateDurableCandidate -or !$ValidateReservedStorage -or !$ValidateRecovery)) { throw 'Supervisor interruption requires registered APK hook interruption with recovery.' }
if ($ValidateInstallRecovery -and (!$ValidateCandidate -or !$ValidateDurableCandidate -or !$ValidateReservedStorage -or !$CandidatePowerCut -or $ValidateRecovery -or $ValidatePersistence -or $ValidateUpgrade -or $ValidateRemoval -or $DeferCandidateRecovery -or $CandidateFault -ne 'none')) { throw 'Successful install recovery requires isolated durable install without other lifecycle modes or faults.' }
if ($ValidateOwnedCandidate -and (!$ValidateDurableCandidate -or $ValidatePersistence -or !($ValidateInstallRecovery -or $ValidateRecovery -or $ValidateUpgradeRecovery -or $ValidateRemovalRecovery))) { throw 'Owned candidate requires a durable lifecycle with a bound recovery baseline.' }
if ($ValidateCoordinatorInterruption -and (!$ValidateOwnedCandidate -or !$ValidateSupervisorInterruption -or $CandidatePowerCut -or $DeferCandidateRecovery -or $ValidateServices)) { throw 'Coordinator interruption requires owned supervisor hook interruption; same-boot recovery has separate evidence from power-cut and service modes.' }
if ($ValidateFixedProductEntry -and (!$ValidateOwnedCandidate -or $TraceCandidate -or $ValidateUpgrade -or $ValidateSupervisorInterruption -or $CandidateFault -ne 'none' -or !($ValidateInstallRecovery -or $ValidateRemovalRecovery))) { throw 'Fixed entries require normal owned install/removal with full recovery.' }
$ownedSetting = if ($ValidateOwnedCandidate) { 'ELYSIUM_OWNED_CANDIDATE=1 ' } else { '' }
if ($ValidateFixedProductEntry) { $ownedSetting += 'ELYSIUM_FIXED_PRODUCT_ENTRY=1 ' }
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
Assert-QemuArtifactBudget -ProjectRoot $projectRoot | Out-Null
$baseline = Get-Content (Join-Path $PSScriptRoot 'm0-n5105.json') -Raw | ConvertFrom-Json
$profile = Get-Content ([IO.Path]::GetFullPath((Join-Path $PSScriptRoot $baseline.profile))) -Raw | ConvertFrom-Json
$artifact = $profile.buildBaseline.artifacts.($baseline.disk.artifact)
$imagePath = (Resolve-Path (Join-Path $projectRoot ".tmp/qemu/images/$($artifact.filename -replace '\.gz$', '')")).Path
$probePath = (Resolve-Path (Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/examples/package-isolation-probe')).Path
$productPath = (Resolve-Path (Join-Path $projectRoot 'target/x86_64-unknown-linux-musl/release/elysiumd')).Path
$productHash = (Get-FileHash $productPath -Algorithm SHA256).Hash.ToLowerInvariant()
$probeHash = (Get-FileHash $probePath -Algorithm SHA256).Hash.ToLowerInvariant()
& (Join-Path $PSScriptRoot 'Test-QemuBaseline.ps1') -RequireRuntime -RuntimePath $RuntimePath | Out-Null
& (Join-Path $PSScriptRoot 'Test-QemuProductTopology.ps1') | Out-Null
$runtime = & (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1') -RuntimePath $RuntimePath
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try { $listener.Start(); $managementPort = ([Net.IPEndPoint]$listener.LocalEndpoint).Port } finally { $listener.Stop() }
$topology = & (Join-Path $PSScriptRoot 'New-QemuProductTopology.ps1') -PortCount 2 -EnableLocalManagement -ManagementHostPort $managementPort
$evidence = Join-Path $projectRoot ('.tmp/qemu/evidence/package-isolation-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
[IO.Directory]::CreateDirectory($evidence) | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false)
$sshOptions = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$evidence/known-hosts",'-o','LogLevel=ERROR','-o','ConnectTimeout=2','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3')
$sshArguments = @($sshOptions) + @('-p',[string]$managementPort,'root@127.0.0.1')
$scpArguments = @('-O') + @($sshOptions) + @('-P',[string]$managementPort)
$facts = [ordered]@{}
$facts.fixedProductEntrypoints = [bool]$ValidateFixedProductEntry
$process = $null
$runError = $null
$baseBefore = (Get-FileHash $imagePath -Algorithm SHA256).Hash.ToLowerInvariant()

function Assert-JointPreparation($Saved) {
  $prepared = $Saved.productPreparation
  if ($prepared.scope -ne 'preparedJointCandidateBaselineOnly' -or $prepared.receipt.manifestSha256 -ne $Saved.receipt.manifestSha256 -or $prepared.serviceBinding.fileSha256 -ne $Saved.serviceBinding.fileSha256 -or $prepared.receipt.planSha256 -ne $prepared.serviceBinding.planSha256 -or $prepared.candidateReverified -ne $true -or $prepared.servicesReverified -ne $true -or $prepared.journalBound -ne $true -or $prepared.transactionFinalized -ne $false -or $prepared.canExecute -ne $false) { throw 'Original joint baseline preparation missing or mismatched.' }
  if ($prepared.capacity.scope -ne 'remainingJointBaselineCapacityOnly' -or $prepared.capacity.requiredBytes -le 16MB -or $prepared.capacity.requiredBytes -gt $prepared.capacity.availableBytes -or $prepared.capacity.requiredInodes -gt $prepared.capacity.availableInodes -or $prepared.capacity.canExecute -ne $false -or $prepared.recoveryMount.scope -ne 'registeredRecoveryMountObservationOnly' -or $prepared.candidateMount.scope -ne 'registeredCandidateMountObservationOnly') { throw 'Joint baseline capacity or registered mount verification missing.' }
}
function Invoke-Guest([string]$Command) {
  $output = ((& ssh @sshArguments $Command 2>&1) -join "`n").Trim()
  if ($LASTEXITCODE -ne 0) { throw "Guest probe failed: $output" }
  return $output
}

function Get-CandidateDevice {
  $devices = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-candidate ] && [ "$(cat "$disk/size")" = 524288 ] && basename "$disk"; done; true'
  if ($devices -notmatch '^vd[a-z]+$') { throw "Candidate test disk identity ambiguous or missing: $devices" }
  return "/dev/$devices"
}

function Assert-PrivateExecution($Report, [string]$Plan) {
  if ($ValidateOwnedCandidate) {
    if (($ValidateUpgradeRecovery -or $ValidateRemovalRecovery) -and ($Report.candidateBaseline.manifestSha256 -notmatch '^[0-9a-f]{64}$' -or $Report.candidateBaseline.planSha256 -ne $Plan -or $Report.candidateBaseline.canExecute -ne $false -or $Report.preparationHeldByParent -ne $true -or $Report.immutableHandoffVerified -ne $true)) { throw 'Owned lifecycle baseline or continuous preparation missing.' }
    if ($Report.guardian.normalDisarmVerified -ne $true -or (!$ValidateFixedProductEntry -and ($Report.guardian.productWorkerLifecycleVerified -ne $true -or $Report.guardian.earlyDisarmRefused -ne $true))) { throw 'Owned guardian early refusal or normal disarm missing.' }
    if ($Report.productPayloadExecutionVerified -ne $true) { throw 'Product bounded payload execution missing.' }
    Assert-OwnedExecution $Report
  } elseif ($Report.guardian.normalDisarmVerified -ne $true -or $Report.guardian.canExecute -ne $false -or $Report.supervisorCleanup.allGroupsRemoved -ne $true) { throw 'Legacy live supervisor cleanup missing.' }
  if ($Report.supervisorControllers.restored -ne $true -or $Report.scope -ne 'disposableLockedCandidateExecutionOnly' -or $Report.planSha256 -ne $Plan -or $Report.canExecute -ne $false -or $Report.coordinatorHeld -ne $true -or $Report.freshStateVerified -ne $true -or $Report.candidateRegistryHeld -ne $true -or $Report.parentNamespaceUnchanged -ne $true -or $Report.loopDetachedBeforeReopen -ne $true -or $Report.mountedRoot.scope -ne 'registeredCandidateMountObservationOnly' -or $Report.mountedRoot.canExecute -ne $false -or $Report.recoveryMount.scope -ne 'registeredRecoveryMountObservationOnly') { throw 'Private candidate execution scope incomplete.' }
}

function Assert-FixedProductEntry($Report) {
  . (Join-Path $PSScriptRoot 'fixtures/PackageTreeEffects.ps1')
  $entry = $Report.fixedEntryEvidence
  $supervisor = $entry.supervisor
  $worker = $supervisor.workerStdout | ConvertFrom-Json
  $parent = $Report.productParent
  $launch = $parent.launch
  if ($entry.sourcePathReplacedBeforeLaunch -ne $true -or $entry.sourcePathRestored -ne $true -or $launch.scope -ne 'sealedProductSupervisorLaunchOnly' -or $launch.planSha256 -ne $Report.planSha256 -or $launch.runtimeSha256 -ne $productHash -or $launch.runtimeBytes -ne (Get-Item $productPath).Length -or $launch.canExecute -ne $false) { throw 'Fixed service launch reopened a source pathname or lost original resources.' }
  foreach ($role in @('supervisor','worker')) { if ($entry.observed.$role.links -ne 0 -or $entry.observed.$role.seals -ne 15 -or $entry.observed.$role.device -ne $launch.runtimeDevice -or $entry.observed.$role.inode -ne $launch.runtimeInode -or $entry.observed.$role.environmentEmpty -ne $true) { throw "Product $role does not use original sealed ELF/empty environment." } }
  if ($Report.fixedProductEntry -ne $true -or $supervisor.scope -ne 'fixedCandidateSupervisorOnly' -or $supervisor.workerSuccess -ne $true -or $supervisor.workerExitCode -ne 0 -or $supervisor.workerStderr -ne '' -or $supervisor.kernelQuiescent -ne $true -or $supervisor.outputLimitBytes -ne 65536 -or $supervisor.timeoutMillis -ne 120000 -or $supervisor.guardian.normalDisarmVerified -ne $true -or $supervisor.transactionFinalized -ne $false -or $supervisor.canExecute -ne $false) { throw 'Fixed supervisor protocol or cleanup incomplete.' }
  if ($worker.scope -ne 'fixedCandidateWorkerOnly' -or $worker.payloadStopped -ne $true -or $worker.candidateUnmounted -ne $true -or $worker.transactionFinalized -ne $false -or $worker.canExecute -ne $false -or $worker.result.diagnostics.phase -ne 'payloadStopped' -or $worker.result.diagnostics.stderrBytes -ne 0) { throw 'Fixed worker did not complete bounded native execution and unmount.' }
  foreach ($object in @($supervisor,$worker,$parent,$worker.serviceResources,$worker.result.materials,$worker.result.execution,$worker.candidateBaseline)) { if ($object.planSha256 -ne $Report.planSha256 -or $object.canExecute -ne $false) { throw 'Fixed entry plan/permission differs.' } }
  if ($parent.scope -ne 'preparedParentSupervisionOnly' -or $parent.kernelQuiescent -ne $true -or $parent.outputLimitBytes -ne 65536 -or $parent.timeoutMillis -ne 130000 -or $parent.transactionFinalized -ne $false -or $worker.serviceResources.scope -ne 'sealedServiceResourcesOnly' -or $worker.serviceResources.recordSha256 -ne $parent.admittedRecordSha256 -or $worker.serviceResources.directoryCount -ne 6 -or $worker.serviceResources.resourcesSha256 -notmatch '^[0-9a-f]{64}$') { throw 'Fixed entry original admission/resources missing.' }
  $materials = $worker.result.materials
  Assert-PackageTreeEffects $worker $materials.action
  $inputs = if ($materials.action -eq 'install') { 30 } elseif ($materials.action -eq 'remove') { 1 } else { throw 'Fixed entry unsupported action.' }
  if ($materials.scope -ne 'sealedCandidateMaterialsOnly' -or $materials.inputFiles -ne $inputs -or $materials.runtimeSha256 -ne $productHash -or $materials.runtimeBytes -ne (Get-Item $productPath).Length -or $worker.serviceResources.runtimeSha256 -ne $productHash -or $worker.serviceResources.runtimeBytes -ne $materials.runtimeBytes -or $materials.transactionFinalized -ne $false) { throw 'Fixed entry execution material selection changed.' }
  foreach ($role in @('supervisor','worker','payload')) { if ($entry.observed.$role.runtimeSha256 -ne $productHash) { throw "Real product $role image not observed." } }
  $run = '/elysium-packages/run-' + $parent.workload.runId
  if ($entry.observed.worker.cgroup.Trim() -ne "0::$run/worker" -or $entry.observed.payload.cgroup.Trim() -ne "0::$run/payload" -or $entry.observed.supervisor.cgroup.Contains($run) -or $entry.observed.payload.pid1 -ne $true) { throw 'Actual product process placement differs.' }
  if ($worker.publication -ne ('/root/package-execution-backing/product-execution-' + $Report.planSha256) -or $worker.candidateBaseline.manifestSha256 -notmatch '^[0-9a-f]{64}$') { throw 'Fixed publication/baseline binding differs.' }
  foreach ($field in @('mountId','device','backingInode','backingDevice')) { if ($worker.candidateMount.$field -ne $Report.mountedRoot.$field) { throw "Fixed worker mount $field differs." } }
  foreach ($field in @('schemaVersion','planSha256','runId','bootId','cgroupDevice','cgroupInode')) { if ($parent.workload.$field -ne $Report.persistedWorkload.$field) { throw "Fixed parent workload $field differs." } }
}

function Assert-OwnedExecution($Report) {
  if ($ValidateFixedProductEntry) { Assert-FixedProductEntry $Report } else {
  if ((!$ValidateSupervisorInterruption -and $Report.wrongSupervisorImageRefused -ne $true) -or $Report.productWorkspaceChecks.wrongProductImageRefused -ne $true) { throw 'Fixed entries accepted a different running executable.' }
  $materials = $Report.productMaterialsChecks
  if ($materials.historicalUpgradeRefused -eq $true) {
    if ($materials.canExecute -ne $false -or $null -ne $Report.productMaterials) { throw 'Historical upgrade acquired product materials.' }
  } else {
    $materialReport = $materials.report
    if ($materials.runtimeDigestRefused -ne $true -or $materials.changedRootRefused -ne $true -or $materials.originalPlanBound -ne $true -or $materials.canExecute -ne $false -or $materialReport.scope -ne 'sealedCandidateMaterialsOnly' -or $materialReport.planSha256 -ne $Report.planSha256 -or $materialReport.runtimeSha256 -ne $productHash -or $materialReport.runtimeBytes -ne (Get-Item $productPath).Length -or $materialReport.transactionFinalized -ne $false -or $materialReport.canExecute -ne $false) { throw 'Product materials preparation or refusal coverage missing.' }
    $expectedInputs = if ($materialReport.action -eq 'remove') { 1 } elseif ($materialReport.action -eq 'install') { 30 } else { throw 'Unsupported materials action.' }
    if ($materialReport.inputFiles -ne $expectedInputs) { throw 'Product materials input selection changed.' }
    if ($materialReport.action -eq 'remove' -or $CandidateFault -eq 'none') {
      foreach ($field in @('scope','planSha256','action','inputFiles','runtimeSha256','runtimeBytes','transactionFinalized','canExecute')) { if ($Report.productMaterials.$field -ne $materialReport.$field) { throw "Published execution materials $field differ." } }
    }
  }
  if (!$ValidateSupervisorInterruption) {
    $parent = $Report.productParent
    if ($parent.scope -ne 'preparedParentSupervisionOnly' -or $parent.planSha256 -ne $Report.planSha256 -or $parent.admittedRecordSha256 -notmatch '^[0-9a-f]{64}$' -or $parent.outputLimitBytes -ne 65536 -or $parent.timeoutMillis -ne 130000 -or $parent.kernelQuiescent -ne $true -or $parent.transactionFinalized -ne $false -or $parent.canExecute -ne $false) { throw 'Product parent preparation-to-stop lifecycle missing.' }
    foreach ($field in @('schemaVersion','planSha256','runId','bootId','cgroupDevice','cgroupInode')) { if ($parent.workload.$field -ne $Report.persistedWorkload.$field) { throw "Product parent workload $field differs." } }
  }
  $workspaceChecks = $Report.productWorkspaceChecks
  $resources = $workspaceChecks.serviceResources
  if ($resources.refusals -ne 8 -or $resources.consumedOnce -ne $true -or $resources.canExecute -ne $false) { throw 'Service resource refusals or single consumption missing.' }
  if ($resources.report.scope -ne 'sealedServiceResourcesOnly' -or $resources.report.planSha256 -ne $Report.planSha256 -or $resources.report.recordSha256 -notmatch '^[a-f0-9]{64}$' -or $resources.report.resourcesSha256 -notmatch '^[a-f0-9]{64}$' -or $resources.report.runtimeSha256 -ne $facts.productStartupSha256 -or $resources.report.runtimeBytes -le 0 -or $resources.report.directoryCount -ne 6 -or $resources.report.canExecute -ne $false) { throw 'Service resource report differs from original admission.' }
  if (!$ValidateSupervisorInterruption -and $resources.report.recordSha256 -ne $Report.productParent.admittedRecordSha256) { throw 'Service resources do not bind original parent admission.' }
  if ($workspaceChecks.wrongRoleBeforeCallback -ne $true -or $workspaceChecks.registeredLocksHeld -ne $true -or $workspaceChecks.callbackErrorPreserved -ne $true -or $workspaceChecks.payloadSignal -ne 9 -or $workspaceChecks.candidateUnmounted -ne $true -or $workspaceChecks.loopDetached -ne $true -or $workspaceChecks.catalogsReopen -ne $true -or $workspaceChecks.canExecute -ne $false) { throw 'Product worker workspace failure cleanup coverage missing.' }
  if ($Report.scope -eq 'disposableLockedCandidateExecutionOnly') {
    $workspace = $Report.productWorkspace
    if ($workspace.scope -ne 'ownedWorkerWorkspaceOnly' -or $workspace.payloadStoppedBeforeUnmount -ne $true -or $workspace.registeredImagesHeld -ne $true -or $workspace.canExecute -ne $false -or $workspace.baseline.planSha256 -ne $Report.planSha256 -or $workspace.baseline.manifestSha256 -notmatch '^[0-9a-f]{64}$' -or $workspace.baseline.canExecute -ne $false) { throw 'Product worker workspace completion missing.' }
    foreach ($field in @('mountId','device','backingInode','backingDevice')) { if ($workspace.candidateMount.$field -ne $Report.mountedRoot.$field) { throw "Product workspace candidate mount $field differs." } }
  } elseif ($Report.productWorkspaceEntered -ne $true) { throw 'Interrupted worker did not enter product workspace orchestration.' }
  if (($Report.productPayloadFailureChecks.checks -join ',') -ne 'stdout,stderr,observer,nonzero' -or $Report.productPayloadFailureChecks.originalPayloadEmpty -ne $true -or $Report.productPayloadFailureChecks.hostServicesUnchanged -ne $true -or $Report.productPayloadFailureChecks.privateNetworkVerified -ne $true -or $Report.productPayloadFailureChecks.diagnosticsRetained -ne $true -or $Report.productPayloadFailureChecks.replayRefused -ne $true -or $Report.productPayloadFailureChecks.canExecute -ne $false) { throw 'Product payload failure cleanup coverage missing.' }
  if ($Report.productPayloadFailureChecks.sealedInputsProtected -ne $true) { throw 'Sealed candidate input write protection missing.' }
  if ($Report.productBundlePublished -ne $true -or $Report.productBundleTamperingRejected -ne $true) { throw 'Product candidate bundle publication missing.' }
  if ($Report.productCandidatePolicyBound -ne $true) { throw 'Product candidate isolation policy was not bound.' }
  }
  $binding = $Report.persistedWorkload
  if ($Report.persistentOwnershipVerified -ne $true -or $Report.supervisorCleanup.scope -ne 'persistedFrozenEmptyWorkload' -or $Report.supervisorCleanup.kernelQuiescent -ne $true -or $Report.supervisorCleanup.allGroupsRemoved -ne $false -or $binding.runId -notmatch '^[0-9a-f]{64}$' -or $binding.planSha256 -ne $Report.planSha256) { throw 'Persistent candidate ownership receipt missing.' }
  $run = '/sys/fs/cgroup/elysium-packages/run-' + $binding.runId
  $kernel = Invoke-Guest "cat $run/cgroup.freeze $run/cgroup.events"
  if ($kernel -notmatch '(?m)^1$' -or $kernel -notmatch '(?m)^populated 0$' -or $kernel -notmatch '(?m)^frozen 1$') { throw 'Persistent candidate not kernel-quiescent.' }
  if ((Invoke-Guest "cat $run/cgroup.procs $run/worker/cgroup.procs $run/payload/cgroup.procs") -ne '') { throw 'Owned descendants remain.' }
  $inode = (Invoke-Guest "ls -id $run") -split '\s+'
  if ([uint64]$inode[0] -ne [uint64]$binding.cgroupInode -or (Invoke-Guest 'cat /proc/sys/kernel/random/boot_id') -ne $binding.bootId) { throw 'Owned candidate kernel identity differs.' }
  $record = (Invoke-Guest ("cat /root/package-candidate-store/journal/tx-" + $Report.planSha256 + '/003.json')) | ConvertFrom-Json
  foreach ($field in @('schemaVersion','planSha256','runId','bootId','cgroupDevice','cgroupInode')) {
    if ($record.record.workload.$field -ne $binding.$field) { throw "Actual candidate journal ownership $field differs." }
  }
}

function Assert-CandidateStorage($Storage, [bool]$ReadOnly = $false) {
  if ($Storage.capacityInodes -ne 16384) { throw 'Candidate inode capacity changed.' }
  if ($ValidateDurableCandidate) {
    if ($Storage.scope -ne 'disposableCandidateExt4Only' -or $Storage.diskBytes -ne 134217728 -or $Storage.capacityBytes -ge 134217728 -or $Storage.capacityBytes -lt 117440512 -or $Storage.readonly -ne $ReadOnly -or $Storage.canExecute -ne $false) { throw 'Durable candidate storage boundary changed.' }
    if ($Storage.registered.role -ne 'candidate' -or $Storage.registered.wrongBackingAndModeRejected -ne $true -or $Storage.registered.canExecute -ne $false -or $Storage.registered.reservation.allocatedBytes -lt 134217728 -or $Storage.registered.reservation.bytes -ne 134217728 -or $Storage.registered.mount.scope -ne 'registeredCandidateMountObservationOnly' -or $Storage.registered.mount.canExecute -ne $false) { throw 'Candidate registration or mounted backing verification missing.' }
  } elseif ($Storage.scope -ne 'disposableCandidateTmpfsOnly' -or $Storage.capacityBytes -ne 134217728) { throw 'Volatile candidate capacity changed.' }
}

try {
  # Freeze this run's binary: a concurrent build must not change what gets
  # uploaded after restart or make one report cover two different executables.
  $frozenProbe = Join-Path $evidence 'package-isolation-probe-bin'
  [IO.File]::Copy($probePath, $frozenProbe, $false)
  if ((Get-FileHash $frozenProbe -Algorithm SHA256).Hash.ToLowerInvariant() -ne $probeHash) { throw 'Probe changed while freezing this validation.' }
  $probePath = $frozenProbe
  $frozenProduct = Join-Path $evidence 'elysiumd-bin'
  [IO.File]::Copy($productPath, $frozenProduct, $false)
  if ((Get-FileHash $frozenProduct -Algorithm SHA256).Hash.ToLowerInvariant() -ne $productHash) { throw 'Product binary changed while freezing validation.' }
  $productPath = $frozenProduct
  $bootDisk = "file=$imagePath,format=raw,if=virtio,snapshot=on"
  if ($CandidatePowerCut) {
    if (!$runtime.QemuImg) { throw 'qemu-img required for persistent disposable boot overlay.' }
    $bootOverlay = Join-Path $evidence 'boot-overlay.qcow2'
    if (Test-Path -LiteralPath $bootOverlay) { throw 'Refusing existing test boot overlay.' }
    & $runtime.QemuImg create -f qcow2 -F raw -b $imagePath $bootOverlay | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not create disposable boot overlay.' }
    $bootDisk = "file=$bootOverlay,format=qcow2,if=virtio"
    $facts.bootOverlayPreservedAcrossTermination = $true
  }
  $extraDisks = @()
  if ($hasCandidateStore) {
    # A new test-only image; never format or attach a physical host disk.
    $candidateDisk = [IO.Path]::GetFullPath((Join-Path $evidence 'candidate-store.raw'))
    if (!$candidateDisk.StartsWith([IO.Path]::GetFullPath($evidence) + [IO.Path]::DirectorySeparatorChar)) { throw 'Candidate disk escaped evidence directory.' }
    $disk = [IO.File]::Open($candidateDisk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $disk.SetLength(256MB) } finally { $disk.Dispose() }
    $linuxDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($candidateDisk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or !$linuxDisk.StartsWith('/mnt/')) { throw 'Cannot resolve test disk in WSL.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -L ely-candidate $linuxDisk
    if ($LASTEXITCODE -ne 0) { throw 'Could not format disposable candidate image.' }
    $facts.candidateTestDiskBytes = 256MB
    $extraDisks = @('-drive', "file=$candidateDisk,format=raw,if=none,id=candidate-store", '-device', 'virtio-blk-pci,drive=candidate-store,serial=ely-candidate')
  }
  if ($ValidateDurableCandidate) {
    # Fixed test-only execution disk, separate from the recovery filesystem.
    $executionDisk = [IO.Path]::GetFullPath((Join-Path $evidence 'candidate-execution.raw'))
    if (!$executionDisk.StartsWith([IO.Path]::GetFullPath($evidence) + [IO.Path]::DirectorySeparatorChar)) { throw 'Execution disk escaped evidence directory.' }
    $disk = [IO.File]::Open($executionDisk, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    try { $disk.SetLength(256MB) } finally { $disk.Dispose() }
    $linuxDisk = ((& wsl -d Ubuntu-24.04 -- wslpath -u ($executionDisk.Replace('\','/'))) -join '').Trim()
    if ($LASTEXITCODE -ne 0 -or !$linuxDisk.StartsWith('/mnt/')) { throw 'Cannot resolve execution test disk.' }
    & wsl -d Ubuntu-24.04 -- mkfs.ext4 -F -q -m 0 -b 4096 -J size=4 -N 16384 -L ely-execution $linuxDisk
    if ($LASTEXITCODE -ne 0) { throw 'Could not format disposable execution image.' }
    $facts.executionTestDiskBytes = 256MB
    $extraDisks += @('-drive', "file=$executionDisk,format=raw,if=none,id=candidate-execution", '-device', 'virtio-blk-pci,drive=candidate-execution,serial=ely-execution')
  }
  $arguments = @('-name','Elysium-Package-Isolation','-machine',$baseline.machine,'-m',[string]$baseline.memoryMiB,'-smp',[string]$baseline.cpus,
    '-drive',"if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",
    '-drive',$bootDisk,'-display','none','-monitor','none','-serial',"file:$evidence/serial.log") + $extraDisks + @($topology.QemuArguments)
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
  $facts.kernel = Invoke-Guest 'uname -r'
  if ($facts.release -ne $profile.buildBaseline.release -or $facts.kernel -ne $profile.buildBaseline.kernel) { throw 'Wrong OpenWrt baseline.' }
  $hashCommand = 'sha256sum /lib/apk/db/installed /lib/apk/db/scripts.tar.gz /lib/apk/db/triggers /etc/apk/world /etc/config/network'
  $facts.stateBefore = Invoke-Guest $hashCommand
  $facts.networkConfigBefore = Invoke-Guest 'cat /etc/config/network'
  if ($hasCandidateStore) {
    $candidateDevice = Get-CandidateDevice
    $facts.candidateDevice = $candidateDevice
    $storeMount = if ($ValidateReservedStorage) { '/root/package-candidate-backing' } else { '/root/package-candidate-store' }
    $null = Invoke-Guest "mkdir -m 700 $storeMount; mount -t ext4 -o nosuid,nodev,noexec $candidateDevice $storeMount && chmod 700 $storeMount"
    $facts.candidateStoreBefore = Invoke-Guest "df -k $storeMount"
  }
  $facts.ujail = Invoke-Guest '/sbin/ujail -h 2>&1 || true'
  $facts.cgroups = Invoke-Guest 'cat /proc/cgroups; cat /proc/self/cgroup'
  $facts.controllersBefore = Invoke-Guest 'cat /sys/fs/cgroup/cgroup.subtree_control'
  $facts.mounts = Invoke-Guest 'cat /proc/mounts'
  & scp @scpArguments $probePath 'root@127.0.0.1:/tmp/package-isolation-probe' 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Probe upload failed.' }
  $facts.guestProbeHash = Invoke-Guest 'sha256sum /tmp/package-isolation-probe | cut -d" " -f1'
  if ($facts.guestProbeHash -ne $probeHash) { throw 'Probe hash mismatch.' }
  $null = Invoke-Guest 'chmod 700 /tmp/package-isolation-probe'
  & scp @scpArguments $productPath 'root@127.0.0.1:/tmp/package-startup-elysiumd' 2>$null
  if ($LASTEXITCODE -ne 0) { throw 'Product startup binary upload failed.' }
  $facts.productStartupSha256 = Invoke-Guest 'sha256sum /tmp/package-startup-elysiumd | cut -d" " -f1'
  if ($facts.productStartupSha256 -ne $productHash) { throw 'Product startup binary hash mismatch.' }
  $null = Invoke-Guest "printf '%s\n' '$productHash' > /tmp/package-startup-elysiumd.sha256; chmod 600 /tmp/package-startup-elysiumd.sha256"
  $null = Invoke-Guest 'chmod 700 /tmp/package-startup-elysiumd'

  if ($ValidateReservedStorage) {
    $raw = Invoke-Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --reserved-recovery create'
    [IO.File]::WriteAllText("$evidence/reserved-storage-before.json", $raw, $utf8)
    $facts.reservedStorageBefore = $raw | ConvertFrom-Json
    $reservationId = $facts.reservedStorageBefore.reservation.reservationId
    if ($reservationId -notmatch '^[0-9a-f]{64}$') { throw 'Invalid product recovery reservation ID.' }
    $preparedRecovery = $facts.reservedStorageBefore.productPreparation
    if ($preparedRecovery.scope -ne 'freshRegisteredRecoveryPreparationOnly' -or $preparedRecovery.canExecute -ne $false -or $preparedRecovery.filesystem.bytes -ne 201326592 -or $preparedRecovery.filesystem.blockSize -notin @(1024,2048,4096) -or $preparedRecovery.filesystem.inodes -le 0 -or $preparedRecovery.filesystem.uuid.Replace('-','') -ne $reservationId.Substring(0,32) -or $preparedRecovery.reservation.allocatedBytes -lt 201326592) { throw 'Product recovery preparation readback missing.' }
    foreach ($field in @('scope','reservationId','manifestSha256','bytes','canExecute')) { if ($preparedRecovery.reservation.$field -ne $facts.reservedStorageBefore.reservation.$field) { throw "Recovery preparation reservation $field changed." } }
    $reservationDigest = $facts.reservedStorageBefore.reservation.manifestSha256
    if ($reservationDigest -notmatch '^[0-9a-f]{64}$' -or $facts.reservedStorageBefore.reservation.reservationId -ne $reservationId -or $facts.reservedStorageBefore.reservation.scope -ne 'preallocatedPrivateImageOnly' -or $facts.reservedStorageBefore.reservation.canExecute -ne $false -or $facts.reservedStorageBefore.registryVerified -ne $true -or $facts.reservedStorageBefore.privateMountLifecycle.parentNamespaceUnchanged -ne $true -or $facts.reservedStorageBefore.privateMountLifecycle.loopsDetached -ne $true -or $facts.reservedStorageBefore.privateMountLifecycle.canExecute -ne $false -or $facts.reservedStorageBefore.mountVerification.scope -ne 'registeredRecoveryMountObservationOnly' -or $facts.reservedStorageBefore.mountVerification.canExecute -ne $false -or $facts.reservedStorageBefore.wrongBackingAndSubdirectoryRejected -ne $true) { throw 'Untrusted workspace reservation receipt.' }
    if (!$facts.reservedStorageBefore.outerEnospc -or $facts.reservedStorageBefore.outerAvailableBytes -ne 0 -or $facts.reservedStorageBefore.backingBytes -ne 201326592 -or $facts.reservedStorageBefore.backingAllocatedBytes -lt 201326592) { throw 'Reserved recovery allocation not proved.' }
  }
  # Fresh ownership preparation observes the same frozen catalog as APK work.
  $manifest = Get-Content (Join-Path $projectRoot 'platform/openwrt/profiles/multi-uplink-artifacts.json') -Raw | ConvertFrom-Json
  foreach ($repo in $manifest.repositories) {
    if ($repo.id -notmatch '^[a-z]+$') { throw 'Invalid repository identity.' }
    $source = Join-Path $projectRoot ".tmp/openwrt-dependencies/multi-uplink/indexes/$($repo.index.localFilename)"
    if ((Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne $repo.index.sha256) { throw 'Frozen index mismatch.' }
    $null = Invoke-Guest "mkdir -p /var/lib/elysium/package-catalog/$($repo.id)"
    & scp @scpArguments $source "root@127.0.0.1:/var/lib/elysium/package-catalog/$($repo.id)/packages.adb" 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Index upload failed.' }
  }
  $probeCommand = 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --ephemeral-openwrt-only > /tmp/isolation-report.json 2> /tmp/isolation-error.txt'
  $null = & ssh @sshArguments $probeCommand 2>&1
  $probeExit = $LASTEXITCODE
  $raw = Invoke-Guest 'cat /tmp/isolation-report.json'
  $errors = Invoke-Guest 'cat /tmp/isolation-error.txt'
  [IO.File]::WriteAllText("$evidence/probe.json", $raw, $utf8)
  [IO.File]::WriteAllText("$evidence/probe-error.txt", $errors, $utf8)
  $facts.stateAfter = Invoke-Guest $hashCommand
  $facts.controllersAfter = Invoke-Guest 'cat /sys/fs/cgroup/cgroup.subtree_control'
  $nativeOutput = Invoke-Guest 'if [ -f /tmp/elysium-package-isolation/native/stdout.log ]; then cat /tmp/elysium-package-isolation/native/stdout.log; fi'
  [IO.File]::WriteAllText("$evidence/native-output.txt", $nativeOutput, $utf8)
  if ($probeExit -ne 0) { throw "Isolation probe failed ($probeExit): $errors" }
  $startupLog = Invoke-Guest 'cat /root/package-startup-workload/product-server.log'
  [IO.File]::WriteAllText("$evidence/product-startup.log", $startupLog, $utf8)
  $facts.probe = $raw | ConvertFrom-Json
  if (!$facts.probe.testOnly -or $facts.probe.canExecute -ne $false -or !$facts.probe.hostStateUnchanged) { throw 'Invalid isolation report.' }
  if ($facts.stateBefore -ne $facts.stateAfter) { throw 'Package or network state changed.' }
  if ($facts.controllersBefore -ne $facts.controllersAfter -or !$facts.probe.resources.allGroupsRemoved -or !$facts.probe.controllerSettings.restored) { throw 'Resource cleanup incomplete.' }
  if ($facts.probe.supervision.scope -ne 'disposableAbruptWorkerCleanupOnly' -or $facts.probe.supervision.checks -ne 3 -or $facts.probe.supervision.canExecute -ne $false) { throw 'Supervisor failure coverage missing.' }
  foreach ($mode in @('exit','kill','timeout')) {
    $failure = $facts.probe.supervision.failures.$mode
    if ($failure.ready.ready -ne $true -or $failure.cleanup.allGroupsRemoved -ne $true -or $failure.parentNamespaceUnchanged -ne $true -or $failure.canExecute -ne $false) { throw "Supervisor $mode cleanup incomplete." }
  }
  $owned=$facts.probe.ownedWorkload
  if ($owned.scope -ne 'disposableKernelWorkloadRecoveryOnly' -or $owned.canExecute -ne $false) { throw 'Kernel workload evidence missing.' }
  foreach ($field in @('productGuardianWorkerFailureStopped','productGuardianWorkerLimitStopped','productGuardianDropStopped','productGuardianStartupFailureStopped','sealedOwnershipHandoffVerified','freshOwnedScopeVerified','freshScopeErrorStopped','freshScopeAdmissionClosed','freshScopeLocksHeld','freshScopeRecoveryHeld','sandboxBranchesOwned','replacedBranchRejected','sandboxLimitsVerified','sameBootRebootProofRejected','reopenedExecutionRejected','selfRecoveryRejected','coordinatorAndHistoryHeld','ownerAbruptExitVerified','durableAdmissionRequired','originalHandlesDroppedBeforeReopen','wrongBootInodeRunRejected','unrelatedWorkPreserved','kernelRecursiveKillVerified','pinnedFrozenEmptyProof','wrongProofRejected','thawedProofRejected','legacyRecoveryBlocked','privateReconstructionVerified','historyUnchangedByReconstruction')) {
    if ($owned.$field -ne $true) { throw "Kernel workload $field failed." }
  }
  $startup=$facts.probe.workloadStartup
  if ($startup.scope -ne 'disposableProductStartupWorkloadRecovery' -or $startup.configurationRefusals -ne 6 -or $startup.canExecute -ne $false) { throw 'Product workload startup evidence missing.' }
  foreach ($field in @('unknownInventoryPreservedBeforeSignal','ownedWorkStoppedBeforeListen','coordinatorHeld','authenticatedReadOnlyStatus','httpDidNotSignalOrReconcile','restartIdempotent','immutableOwnershipPreserved')) {
    if ($startup.$field -ne $true) { throw "Product workload startup $field failed." }
  }
  foreach ($field in @('missingHistoryNotCreated','authenticationBeforeProvision','privateRootCreated','unsafeRootNotRepaired','unownedRootMemberPreserved','rootRetainedOnRestart','sameBootMissingRunRejected','globalControllersUnchanged')) {
    if ($startup.rootProvision.$field -ne $true) { throw "Workload root provision $field failed." }
  }
  $owners=$facts.probe.supervision.ownerFailures
  if ($owners.scope -ne 'disposableAbruptSupervisorCleanupOnly' -or $owners.checks -ne 4 -or $owners.canExecute -ne $false) { throw 'Supervisor-death guardian coverage missing.' }
  foreach ($mode in @('owner-exit','owner-kill','owner-cleaned-kill','owner-restored-kill')) {
    $failure=$owners.failures.$mode
    if ($mode -in @('owner-cleaned-kill','owner-restored-kill') -and $failure.guardian.cleanup.alreadyRemovedByOwner -ne $true) { throw 'Guardian did not handle owner death after group removal.' }
    if ($failure.guardian.ownerDeathConfirmedByPidfd -ne $true -or $failure.guardian.cleanup.allGroupsRemoved -ne $true -or $failure.guardian.cleanup.pinnedIdentityVerified -ne $true -or $failure.guardian.cleanup.controllerSettings.restored -ne $true -or $failure.parentNamespaceUnchanged -ne $true) { throw "Independent guardian $mode cleanup incomplete." }
  }
  if ($facts.probe.ownedWorkload.candidateBaselineRefusalsVerified -ne $true) { throw 'Sealed candidate baseline refusal coverage missing.' }
  if ($facts.probe.ownedWorkload.productParentFailureChecks -ne 4) { throw 'Product parent spawn/relative/nonzero/output-limit failure coverage missing.' }
  if (!$facts.probe.native.shellWriteConfined -or @($facts.probe.native.payload.checks).Count -ne 26) { throw 'Native isolation validation incomplete.' }
  if ($ValidateCandidate) {
    $manifest = Get-Content (Join-Path $projectRoot 'platform/openwrt/profiles/multi-uplink-artifacts.json') -Raw | ConvertFrom-Json
    $null = Invoke-Guest 'mkdir -m 700 /root/package-candidate-cache'
    foreach ($package in $manifest.artifacts) {
      if ($package.filename -notmatch '^[A-Za-z0-9+._~-]+\.apk$') { throw 'Invalid artifact filename.' }
      $source = Join-Path $projectRoot ".tmp/openwrt-dependencies/multi-uplink/packages/$($package.filename)"
      if ((Get-FileHash $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne $package.sha256) { throw 'Frozen package mismatch.' }
      & scp @scpArguments $source "root@127.0.0.1:/root/package-candidate-cache/$($package.filename)" 2>$null
      if ($LASTEXITCODE -ne 0) { throw 'Package upload failed.' }
    }
    if ($ValidateCoordinatorInterruption) {
      $raw = ((& ssh @sshArguments 'ELYSIUM_ISOLATION_GUEST=disposable-qemu ELYSIUM_OWNED_CANDIDATE=1 ELYSIUM_DURABLE_CANDIDATE=1 ELYSIUM_RESERVED_WORKSPACE=1 ELYSIUM_CANDIDATE_FAULT=postCommitWorkerKill ELYSIUM_SUPERVISOR_INTERRUPT=1 ELYSIUM_COORDINATOR_INTERRUPT=1 /tmp/package-isolation-probe --coordinator-crash' 2>&1) -join "`n").Trim()
      $coordinatorExit = $LASTEXITCODE
      [IO.File]::WriteAllText("$evidence/coordinator-crash-output.txt", $raw, $utf8)
      foreach ($name in @('abandoned-baseline.json','abandoned-guardian.json','abandoned-owner.json','crash-owner.stderr','crash-blocked.json')) {
        $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/$name ]; then cat /tmp/elysium-package-candidate/$name; fi"
        [IO.File]::WriteAllText("$evidence/$name", $content, $utf8)
      }
      $productLog = Invoke-Guest 'if [ -f /root/package-candidate-store/product-server.log ]; then cat /root/package-candidate-store/product-server.log; fi'
      [IO.File]::WriteAllText("$evidence/coordinator-product-startup.log", $productLog, $utf8)
      if ($coordinatorExit -ne 0) { throw "Actual APK coordinator recovery failed: $raw" }
      $report = $raw | ConvertFrom-Json
      $facts.coordinatorInterruption = $report
      if ($report.scope -ne 'actualApkRecoveryAfterAllOwnersExit' -or $report.canExecute -ne $false -or $report.coordinatorExitCode -ne 79 -or $report.supervisorSignal -ne 9 -or $report.guardianSignal -ne 9) { throw 'Original coordinator exit evidence differs.' }
      foreach ($field in @('actualApkAliveAfterOwnersExit','nativeAndHistoryLocksReleased','applyingBeforeStartup','actualApkStoppedByProduct','originalOwnershipPreserved','candidateLoopDetached','outerStateUnchanged')) {
        if ($report.$field -ne $true) { throw "Missing coordinator recovery evidence: $field" }
      }
      $recovered = $report.recovery
      foreach ($field in @('allManifestObjectsVerified','apkStateIdentical','generatedHardlinksRestored','generatedInodeFlagsRestored','planBound','journalBound','serviceJournalBound','preExecutionStateRestored','partialScriptEffectsAbsent','successAndReplayBlocked')) {
        if ($recovered.$field -ne $true) { throw "Incomplete abandoned APK reconstruction: $field" }
      }
      if ($recovered.journalStateBeforeReconcile -ne 'recoveryRequired' -or $recovered.journalState -ne 'recoveryRequired' -or $recovered.canExecute -ne $false -or $report.controllerSettings.restored -ne $true) { throw 'Startup did not reconcile before reconstruction.' }
      $facts.stateAfterCoordinatorRecovery = Invoke-Guest $hashCommand
      $facts.controllersAfterCoordinatorRecovery = Invoke-Guest 'cat /sys/fs/cgroup/cgroup.subtree_control'
      if ($facts.stateAfterCoordinatorRecovery -ne $facts.stateBefore -or $facts.controllersAfterCoordinatorRecovery -ne $facts.controllersBefore) { throw 'Coordinator recovery changed outer state.' }
    } else {
    $privateJournalSetting = if ($requiresRecovery) { 'ELYSIUM_RESERVED_JOURNAL=1 ' } else { '' }
    $privateApplyingSetting = if ($requiresRecovery -and $deferRestore) { 'ELYSIUM_RESERVED_EXPECT_APPLYING=1 ' } else { '' }
    $workspaceSetting = if ($ValidateReservedStorage) { 'ELYSIUM_RESERVED_WORKSPACE=1 ' } else { '' }
    $durableSetting = if ($ValidateDurableCandidate) { 'ELYSIUM_DURABLE_CANDIDATE=1 ' } else { '' }
    $traceSetting = if ($TraceCandidate) { 'ELYSIUM_CANDIDATE_TRACE=1 ' } else { '' }
    $faultSetting = if ($CandidateFault -ne 'none') { "ELYSIUM_CANDIDATE_FAULT=$CandidateFault " } else { '' }
    $persistentSetting = if ($ValidatePersistence) { 'ELYSIUM_CANDIDATE_PERSIST=1 ' } elseif ($ValidateRecovery) { 'ELYSIUM_CANDIDATE_RECOVER=1 ' } else { '' }
    if ($ValidateSupervisorInterruption) { $persistentSetting += 'ELYSIUM_SUPERVISOR_INTERRUPT=1 ' }
    if ($DeferCandidateRecovery) { $persistentSetting += 'ELYSIUM_CANDIDATE_DEFER_RECOVERY=1 ' }
    if ($ValidateInstallRecovery) { $persistentSetting += 'ELYSIUM_INSTALL_BASELINE=1 ' }
    $null = & ssh @sshArguments "${ownedSetting}${durableSetting}${workspaceSetting}${traceSetting}${faultSetting}${persistentSetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate > /tmp/candidate-report.json 2> /tmp/candidate-error.txt" 2>&1
    $candidateExit = $LASTEXITCODE
    foreach ($entry in @(@('/tmp/candidate-report.json','candidate.json'),@('/tmp/fixed-product-entry.json','fixed-product-entry.json'),@('/tmp/elysium-package-candidate/crash-owner.stderr','crash-owner.stderr'),@('/tmp/elysium-package-candidate/crash-guardian.json','crash-guardian.json'),@('/tmp/elysium-package-candidate/crash-worker.json','crash-worker.json'),@('/tmp/elysium-package-candidate/crash-blocked.json','crash-blocked.json'),@('/tmp/candidate-error.txt','candidate-error.txt'),@('/tmp/elysium-package-candidate/stdout.log','candidate-ujail-stdout.txt'),@('/tmp/elysium-package-candidate/stderr.log','candidate-ujail-stderr.txt'),@('/tmp/elysium-package-candidate/rootfs/tmp/apk-stdout.log','candidate-apk-stdout.txt'),@('/tmp/elysium-package-candidate/rootfs/tmp/apk-stderr.log','candidate-apk-stderr.txt'))) {
      $content = Invoke-Guest "if [ -f $($entry[0]) ]; then cat $($entry[0]); fi"
      [IO.File]::WriteAllText((Join-Path $evidence $entry[1]), $content, $utf8)
    }
    $facts.candidateStateAfter = Invoke-Guest $hashCommand
    $outerState = Invoke-Guest 'if [ -f /tmp/elysium-package-candidate/outer-state.json ]; then cat /tmp/elysium-package-candidate/outer-state.json; fi'
    [IO.File]::WriteAllText("$evidence/candidate-outer-state.json", $outerState, $utf8)
    if ($CandidateFault -ne 'none') {
      foreach ($name in @('apk-stdout.log','apk-stderr.log','apk-outcome.json')) {
        $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/$name ]; then cat /tmp/elysium-package-candidate/$name; fi"
        [IO.File]::WriteAllText("$evidence/rejected-$name", $content, $utf8)
      }
    }
    $facts.candidateControllersAfter = Invoke-Guest 'cat /sys/fs/cgroup/cgroup.subtree_control'
    if ($candidateExit -ne 0) { throw "Candidate probe failed: $(Get-Content (Join-Path $evidence 'candidate-error.txt') -Raw)" }
    $facts.candidate = Get-Content (Join-Path $evidence 'candidate.json') -Raw | ConvertFrom-Json
    if ($facts.candidate.canExecute -ne $false -or !$facts.candidate.outerServicesUnchanged -or !$facts.candidate.outerModuleInventoryUnchanged -or !$facts.candidate.controllerSettings.restored) { throw 'Invalid candidate boundary report.' }
    if ($ValidateOwnedCandidate -and !$ValidateFixedProductEntry -and $ValidateInstallRecovery -and ($facts.candidate.payload.productApkEntry -ne $true -or $facts.candidate.payload.productApkEntryRefusals -ne 2)) { throw 'Install did not use the actual product APK entry with both misuse refusals.' }
    if ($ValidateOwnedCandidate -and !$ValidateFixedProductEntry -and $ValidateInstallRecovery -and ($facts.candidate.payload.productRuntimeProtected -ne $true -or $facts.candidate.payload.productRuntimeMutationRefusals -ne 4)) { throw 'Candidate product executable was not independently protected.' }
    if ($ValidateOwnedCandidate -and $ValidateInstallRecovery -and ($facts.candidate.payload.productPid1Verified -ne $true -or $facts.candidate.payload.candidateReportAbsent -ne $true -or $facts.candidate.execution.productInstall.scope -ne 'candidateInstallExecutionOnly' -or $facts.candidate.execution.productInstall.transactionFinalized -ne $false -or $facts.candidate.execution.productInstall.canExecute -ne $false -or $facts.candidate.execution.productInstall.assessment.installedChanges -ne 23)) { throw 'Install did not execute directly as product PID1 with independent product assessment.' }
    if ($ValidateDurableCandidate -and ($ValidateRecovery -or $ValidateInstallRecovery) -and $CandidateFault -ne 'postCommitWorkerKill') { Assert-PrivateExecution $facts.candidate.execution.privateExecution $facts.candidate.persistentRecovery.receipt.planSha256 }
    if ($ValidateInstallRecovery -or ($ValidateDurableCandidate -and $ValidateRecovery)) {
      $fresh=$facts.candidate.execution.privateExecution
      if ($fresh.preparationHeldByParent -ne $true -or $fresh.sealedPlanVerified -ne $true -or $fresh.immutableHandoffVerified -ne $true -or $facts.candidate.persistentRecovery.transactionBudget.initialPreparedHistory -ne $true) { throw 'Install did not retain the live preparation across candidate execution.' }
    }
    if ($CandidateFault -eq 'postCommitWorkerKill') {
      $interrupted = $facts.candidate.execution.privateExecution
      if ($ValidateSupervisorInterruption) {
        if ($facts.candidate.execution.supervisorSignal -ne 9 -or $null -ne $facts.candidate.execution.workerSignal -or $interrupted.coordinatorSurvivedSupervisor -ne $true -or $interrupted.guardian.ownerDeathConfirmedByPidfd -ne $true -or $interrupted.guardian.cleanup.pinnedIdentityVerified -ne $true -or (!$ValidateOwnedCandidate -and $interrupted.guardian.cleanup.alreadyRemovedByOwner -ne $false)) { throw 'Actual APK supervisor death not independently cleaned.' }
        if ($ValidateOwnedCandidate) {
          Assert-OwnedExecution $interrupted
          if ($interrupted.guardian.implementation -ne 'elysiumd' -or $interrupted.guardian.disarmRefusals -ne 1 -or $interrupted.guardianQuiescenceObservedBeforeParentSignal -ne $true -or $interrupted.guardian.cleanup.kernelQuiescent -ne $true -or $interrupted.guardian.cleanup.allGroupsRemoved -ne $false) { throw 'Owned guardian did not independently preserve a frozen empty original group.' }
        }
      } elseif ($ValidateOwnedCandidate) {
        if ($interrupted.guardian.productWorkerLifecycleVerified -ne $true -or $facts.candidate.execution.workerSignal -ne 9 -or $interrupted.guardian.normalDisarmVerified -ne $true -or $interrupted.guardian.earlyDisarmRefused -ne $true) { throw 'Owned worker SIGKILL or guardian disarm missing.' }
        Assert-OwnedExecution $interrupted
      } elseif ($facts.candidate.execution.workerSignal -ne 9 -or $interrupted.guardian.normalDisarmVerified -ne $true) { throw 'Worker death or normal supervisor disarm missing.' }
      if ($interrupted.scope -ne 'disposableInterruptedCandidateExecutionOnly' -or $interrupted.coordinatorHeld -ne $true -or $interrupted.candidateRegistryHeld -ne $true -or $interrupted.freshStateVerified -ne $true -or $interrupted.planSha256 -ne $facts.candidate.persistentRecovery.receipt.planSha256 -or $interrupted.parentNamespaceUnchanged -ne $true -or $interrupted.loopDetachedBeforeReopen -ne $true -or $interrupted.reopenedReadonly -ne $true -or (!$ValidateOwnedCandidate -and $interrupted.supervisorCleanup.allGroupsRemoved -ne $true) -or $interrupted.supervisorControllers.restored -ne $true -or $interrupted.canExecute -ne $false -or $facts.candidate.payload.workerInterrupted -ne $true -or $facts.candidate.payload.apkOutcomeAbsent -ne $true -or $null -ne $facts.candidate.payload.apkExitCode) { throw 'Interrupted APK worker cleanup incomplete.' }
    }
    $publication = $facts.candidate.productStaging
    $runtimeTree = $facts.candidate.productTree
    if ($runtimeTree.scope -ne 'fixedCandidateRuntimeTreeOnly' -or $runtimeTree.planSha256 -ne $facts.candidate.authenticatedArtifacts.planSha256 -or $runtimeTree.manifestSha256 -notmatch '^[0-9a-f]{64}$' -or $runtimeTree.entries -lt 6 -or $runtimeTree.contentBytes -le 0 -or $runtimeTree.sourceReverified -ne $true -or $runtimeTree.canExecute -ne $false -or $facts.candidate.treeReplayRefused -ne $true) { throw 'Product runtime/configuration tree construction incomplete.' }
    if ($publication.scope -ne 'frozenCandidateInputPublicationOnly' -or $publication.planSha256 -ne $facts.candidate.authenticatedArtifacts.planSha256 -or $publication.inputFiles -ne 30 -or $publication.inputBytes -le 0 -or $publication.canExecute -ne $false -or $facts.candidate.publicationReplayRefused -ne $true -or $facts.candidate.stagingReserveExcluded -ne $true -or $facts.candidate.publicReportNotAuthority -ne $true) { throw 'Exact product input publication or refusal coverage missing.' }
    if ($ValidateInstallRecovery -or ($ValidateRecovery -and $ValidateDurableCandidate)) {
      $assembled = $facts.candidate.productPreparation
      if ($assembled.scope -ne 'preparedCandidateTreeAndInputsOnly' -or $assembled.canExecute -ne $false -or $assembled.tree.manifestSha256 -ne $runtimeTree.manifestSha256 -or $assembled.inputs.planSha256 -ne $publication.planSha256 -or $assembled.inputs.inputFiles -ne 30) { throw 'Original preparation did not assemble candidate tree and inputs.' }
      foreach ($field in @('unsafePathsBeforeWrites','scopePoisoned','retryRefused','nativeLockRetained','coordinatorLockRetained','historyPreparedUnbound','requiresReopen','explicitlyCancelled')) {
        if ($facts.candidate.preparationRefusals.$field -ne $true) { throw "Failed preparation retention missing: $field" }
      }
      if ($ValidateReservedStorage) { Assert-JointPreparation $facts.candidate.persistentRecovery }
    }
    Assert-CandidateStorage $facts.candidate.candidateStorageBefore
    if ($ValidateDurableCandidate) {
      $prepared = $facts.candidate.candidateStorageBefore.productPreparation
      $recoveryChecks = $prepared.recoveryChecks
      $recoveryFailure = $recoveryChecks.formatterFailure
      if ($recoveryChecks.wrongRoleBeforeAllocation -ne $true -or $recoveryChecks.invalidSizesBeforeAllocation -ne 3 -or $recoveryChecks.realShortageBeforeAllocation -ne $true -or $recoveryFailure.spawnRefused -ne $true -or $recoveryFailure.requiresReopen -ne $true -or $recoveryFailure.unformattedSuperblock -ne $true -or $recoveryFailure.unassigned -ne $true -or $recoveryFailure.reservation.bytes -ne 33554432 -or $recoveryFailure.reservation.allocatedBytes -lt 33554432 -or $recoveryFailure.reservation.reservationId -eq $reservationId) { throw 'Recovery preparation refusal or retained failure allocation missing.' }
      $receipt = $prepared.receipt
      $reservation = $facts.candidate.candidateStorageBefore.registered.reservation
      $failed = $prepared.formatterFailure
      if ($failed.spawnRefused -ne $true -or $failed.requiresReopen -ne $true -or $failed.unformattedSuperblock -ne $true -or $failed.unassigned -ne $true -or $failed.reservation.bytes -ne 33554432 -or $failed.reservation.allocatedBytes -lt 33554432 -or $prepared.failedAllocationNotReused -ne $true -or $failed.reservation.reservationId -eq $reservation.reservationId) { throw 'Formatter failure did not retain an unassigned allocation.' }
      if ($prepared.wrongRoleBeforeAllocation -ne $true -or $prepared.invalidSizesBeforeAllocation -ne 3 -or $prepared.realShortageBeforeAllocation -ne $true -or $receipt.scope -ne 'freshRegisteredCandidatePreparationOnly' -or $receipt.canExecute -ne $false -or $receipt.filesystem.bytes -ne 134217728 -or $receipt.filesystem.blockSize -ne 4096 -or $receipt.filesystem.inodes -ne 16384 -or $receipt.filesystem.uuid.Replace('-','') -ne $reservation.reservationId.Substring(0,32) -or $receipt.reservation.allocatedBytes -lt 134217728 -or $reservation.allocatedBytes -lt 134217728) { throw 'Product fresh candidate preparation missing or identity changed.' }
      foreach ($field in @('scope','reservationId','manifestSha256','bytes','canExecute')) { if ($receipt.reservation.$field -ne $reservation.$field) { throw "Candidate preparation reservation $field changed." } }
    }
    Assert-CandidateStorage $facts.candidate.candidateStorageAfter ($CandidateFault -eq 'postCommitWorkerKill')
    if ($facts.candidate.candidateStorageBefore.capacityBytes -ne $facts.candidate.candidateStorageAfter.capacityBytes) { throw 'Candidate capacity changed during execution.' }
    if ($CandidateFault -eq 'storageFull' -and (!$facts.candidate.payload.storageEnospcIndependentlyVerified -or $facts.candidate.candidateStorageAfter.availableBytes -ne 0)) { throw 'Candidate full-storage rejection not proved.' }
    if ($CandidateFault -eq 'storageInodes' -and (!$facts.candidate.payload.storageEnospcIndependentlyVerified -or $facts.candidate.candidateStorageAfter.availableInodes -ne 0 -or $facts.candidate.payload.storageExhaustion -ne 'inodes')) { throw 'Candidate inode exhaustion not proved.' }
    if (!$facts.candidate.nativeApkLock.preparationCompetitorBlocked -or !$facts.candidate.nativeApkLock.nativeCompetitorBlocked -or !$facts.candidate.nativeApkLock.identityStable -or !$facts.candidate.nativeApkLock.reacquiredAfterRelease) { throw 'Native APK lock validation incomplete.' }
    if ($facts.candidate.supervisorAssessment.canExecute -ne $false -or $facts.candidate.supervisorAssessment.scope -ne 'candidateApkStateOnly' -or $facts.candidate.supervisorAssessment.packagesBefore -ne 182 -or $facts.candidate.supervisorAssessment.packagesAfter -ne 205 -or $facts.candidate.supervisorAssessment.installedChanges -ne 23 -or !$facts.candidate.supervisorAssessment.worldMatchesIntent -or !$facts.candidate.supervisorAssessment.existingPackagesUnchanged) { throw 'Supervisor candidate assessment incomplete.' }
    if ($CandidateFault -eq 'none') {
      $stopped = if ($ValidateOwnedCandidate -and $ValidateInstallRecovery) { $facts.candidate.payload.payloadStopped } else { $facts.candidate.payload.onlySupervisorRemains }
      if ($facts.candidate.payload.installedChanges -ne 23 -or $facts.candidate.payload.packagesBefore -ne 182 -or $facts.candidate.payload.packagesAfter -ne 205 -or !$facts.candidate.payload.existingPackagesUnchanged -or $facts.candidate.payload.brokenPackageFlags -or !$stopped) { throw 'Invalid candidate install report.' }
    } elseif ($facts.candidate.payload.expectedFault -ne $CandidateFault -or ($CandidateFault -ne 'postCommitWorkerKill' -and $facts.candidate.payload.apkExitCode -ne 0) -or !$facts.candidate.payload.successReportAbsent -or $facts.candidate.payload.packagesBeforeDiscard -ne 205) { throw 'Invalid candidate rejection report.' }
    if ($CandidateFault -ne 'none') {
      if ($ValidateDurableCandidate) {
        if ($facts.candidate.payload.candidateDiscarded -ne $false -or $facts.candidate.payload.candidateQuarantined -ne $true -or $facts.candidate.payload.quarantine.scope -ne 'disposableFailedCandidateQuarantineOnly' -or $facts.candidate.payload.quarantine.readonlyWriteRejected -ne $true -or $facts.candidate.payload.quarantine.canExecute -ne $false) { throw 'Failed durable candidate was not quarantined.' }
        Assert-CandidateStorage $facts.candidate.payload.quarantine.storage $true
      } elseif ($facts.candidate.payload.candidateDiscarded -ne $true) { throw 'Failed volatile candidate was not discarded.' }
    }
    if ($facts.candidateStateAfter -ne $facts.stateBefore -or $facts.candidateControllersAfter -ne $facts.controllersBefore) { throw 'Candidate changed outer state.' }
    if ($ValidateUpgrade) {
      $null = Invoke-Guest 'mkdir -m 700 /tmp/elysium-package-candidate/rootfs/upgrade-fixture'
      foreach ($fixture in @(
        @('r1','.tmp/openwrt-artifacts/x86_64/apk/elysiumd-0.1.0-r1.apk','7a6c89f6596df8c6a541b51d0abefbb26af9a76535310d9a67bb0d6389123f32'),
        @('r2','.tmp/openwrt-artifacts/x86_64/apk-upgrade-fixture/elysiumd-0.1.0-r2.apk','04139576e2f29663d3478e9cb215977d1be76c7e844cbc225d418789614d5465')
      )) {
        $source = Join-Path $projectRoot $fixture[1]
        if ((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant() -ne $fixture[2]) { throw 'Unapproved historical upgrade fixture.' }
        & scp @scpArguments $source "root@127.0.0.1:/tmp/elysium-package-candidate/rootfs/upgrade-fixture/$($fixture[0]).apk" 2>$null
        if ($LASTEXITCODE -ne 0) { throw 'Upgrade fixture upload failed.' }
      }
      $upgradeRecoverySetting = if ($ValidateUpgradeRecovery) { 'ELYSIUM_UPGRADE_RECOVERY=1 ' } else { '' }
      $raw = ((& ssh @sshArguments "${ownedSetting}${durableSetting}${workspaceSetting}${upgradeRecoverySetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-upgrade" 2>&1) -join "`n").Trim()
      $upgradeExit = $LASTEXITCODE
      foreach ($mode in @('bootstrap','upgrade')) {
        foreach ($extension in @('stdout','stderr','json')) {
          $name = "upgrade-$mode.$extension"
          $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/rootfs/tmp/$name ]; then cat /tmp/elysium-package-candidate/rootfs/tmp/$name; fi"
          [IO.File]::WriteAllText("$evidence/$name", $content, $utf8)
        }
        foreach ($extension in @('stdout','stderr')) {
          $name = "upgrade-$mode-ujail.$extension"
          $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/$name ]; then cat /tmp/elysium-package-candidate/$name; fi"
          [IO.File]::WriteAllText("$evidence/$name", $content, $utf8)
        }
      }
      foreach ($name in @('commit-stale.stdout','commit-stale.stderr','commit-stale.json')) {
        $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/rootfs/tmp/$name ]; then cat /tmp/elysium-package-candidate/rootfs/tmp/$name; fi"
        [IO.File]::WriteAllText("$evidence/$name", $content, $utf8)
      }
      $fileEvidence = Invoke-Guest 'if [ -f /tmp/elysium-package-candidate/upgrade-file-evidence.json ]; then cat /tmp/elysium-package-candidate/upgrade-file-evidence.json; fi'
      [IO.File]::WriteAllText("$evidence/upgrade-file-evidence.json", $fileEvidence, $utf8)
      if ($upgradeExit -ne 0) { throw "Candidate upgrade failed: $raw" }
      [IO.File]::WriteAllText("$evidence/candidate-upgrade.json", $raw, $utf8)
      $facts.upgrade = $raw | ConvertFrom-Json
      $commitGuard = $facts.upgrade.upgrade.payload.commitGuard
      if ($commitGuard.scope -ne 'fixedCandidateNativePrecommitOnly' -or !$commitGuard.stalePreparationRejected -or !$commitGuard.rejectedPackageStateUnchanged -or !$commitGuard.nativeLockHeldAtGuard -or !$commitGuard.freshPreparationAccepted -or $commitGuard.canExecute -ne $false) { throw 'Native pre-commit guard evidence incomplete.' }
      $noChange = $commitGuard.noChange
      if ($noChange.scope -ne 'fixedCandidateNoChangeHooksOnly' -or $noChange.canExecute -ne $false) { throw 'No-change hook scope invalid.' }
      foreach ($field in @('staleNoVersionChangeRejected','freshWorldOnlyChangeAccepted','installedScriptsTriggersAndNetworkUnchanged','preAndPostCommitHeldNativeLock','noCommitHooksBypassedGuardForWorldWrite','noScriptsBypassedGuardForWorldWrite','originalWorldIntentRestored')) {
        if ($noChange.$field -ne $true) { throw "No-change hook evidence missing: $field" }
      }
      $hookOrder = $commitGuard.hookOrder
      if ($hookOrder.scope -ne 'fixedCandidateCommitHookOrderingOnly' -or $hookOrder.canExecute -ne $false) { throw 'Commit hook ordering scope invalid.' }
      foreach ($field in @('exactNoopStillRanHooks','packageAndWorldStateUnchanged','firstDirectoryShadowedDuplicate','hiddenHookSkipped','earlierHooksRanBeforeStaleRefusal','laterAndPostHooksSkippedOnRefusal','nativeLockHeldAtGuard')) {
        if ($hookOrder.$field -ne $true) { throw "Commit hook ordering evidence missing: $field" }
      }
      if (($hookOrder.freshPreAndPostOrder -join ',') -ne 'pre-commit:etc-first,pre-commit:lib-next,pre-commit:etc-shadow,pre-commit:guard,pre-commit:lib-last,post-commit:etc-first,post-commit:lib-next,post-commit:etc-shadow,post-commit:guard,post-commit:lib-last' -or ($hookOrder.stalePreOrder -join ',') -ne 'pre-commit:etc-first,pre-commit:lib-next,pre-commit:etc-shadow,pre-commit:guard') { throw 'Actual commit hook trace differs.' }
      if ($ValidateDurableCandidate -and $ValidateUpgradeRecovery) { Assert-PrivateExecution $facts.upgrade.upgrade.privateExecution $facts.upgrade.persistentRecovery.receipt.planSha256 }
      if ($ValidateOwnedCandidate -and ($facts.upgrade.upgrade.privateExecution.candidateBaseline.manifestSha256 -ne $facts.upgrade.persistentRecovery.receipt.manifestSha256 -or $facts.upgrade.persistentRecovery.transactionBudget.initialPreparedHistory -ne $true)) { throw 'Upgrade did not verify its original prepared baseline.' }
      Assert-CandidateStorage $facts.upgrade.candidateStorageAfter
      if ($facts.upgrade.canExecute -ne $false -or $facts.upgrade.supervisorAssessment.upgradedChanges -ne 1 -or $facts.upgrade.supervisorAssessment.packagesAfter -ne 206 -or !$facts.upgrade.configurationPreserved -or !$facts.upgrade.startupLinksPreserved -or !$facts.upgrade.expectedBinaryVerified -or !$facts.upgrade.outerStateUnchanged -or !$facts.upgrade.bootstrap.controllerSettings.restored -or !$facts.upgrade.upgrade.controllerSettings.restored) { throw 'Candidate upgrade evidence incomplete.' }
      if ($facts.upgrade.fixtureRepositories.scope -ne 'disposableUnusedInstallIndexesOnly' -or $facts.upgrade.fixtureRepositories.removedIndexes -ne 5 -or $facts.upgrade.fixtureRepositories.removedBytes -ne 1046678 -or $facts.upgrade.fixtureRepositories.beforeUpgradeBaseline -ne $true) { throw 'Unused install indexes were not verified and pruned before the upgrade baseline.' }
      $facts.stateAfterUpgrade = Invoke-Guest $hashCommand
      if ($facts.stateAfterUpgrade -ne $facts.stateBefore) { throw 'Upgrade changed outer package/network state.' }
    }
    if ($ValidateRemoval) {
      $removalRecoverySetting = if ($ValidateRemovalRecovery) { 'ELYSIUM_REMOVAL_RECOVERY=1 ' } else { '' }
      $raw = ((& ssh @sshArguments "${ownedSetting}${durableSetting}${workspaceSetting}${removalRecoverySetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-removal" 2>&1) -join "`n").Trim()
      $removalExit = $LASTEXITCODE
      foreach ($name in @('removal-simulation.stdout','removal-simulation.stderr','removal.stdout','removal.stderr','removal-report.json')) {
        $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/rootfs/tmp/$name ]; then cat /tmp/elysium-package-candidate/rootfs/tmp/$name; fi"
        [IO.File]::WriteAllText("$evidence/$name", $content, $utf8)
      }
      foreach ($name in @('removal-ujail.stdout','removal-ujail.stderr')) {
        $content = Invoke-Guest "if [ -f /tmp/elysium-package-candidate/$name ]; then cat /tmp/elysium-package-candidate/$name; fi"
        [IO.File]::WriteAllText("$evidence/$name", $content, $utf8)
      }
      if ($removalExit -ne 0) { throw "Candidate removal failed: $raw" }
      [IO.File]::WriteAllText("$evidence/candidate-removal.json", $raw, $utf8)
      $facts.removal = $raw | ConvertFrom-Json
      if ($ValidateOwnedCandidate -and $ValidateDurableCandidate -and $ValidateReservedStorage -and $ValidateRemovalRecovery) { Assert-JointPreparation $facts.removal.persistentRecovery }
      if ($ValidateOwnedCandidate -and !$ValidateFixedProductEntry -and ($facts.removal.execution.privateExecution.productRemovalPrecheck.wrongImageRefusedBeforePublication -ne $true -or $facts.removal.execution.privateExecution.productRemovalPrecheck.baselineRefusalBeforeSpawn -ne $true -or $facts.removal.execution.privateExecution.productRemovalPrecheck.attemptConsumed -ne $true -or $facts.removal.execution.privateExecution.productRemovalPrecheck.candidateUnchanged -ne $true)) { throw 'Product removal pre-spawn refusal or consumed attempt not proved.' }
      if ($ValidateOwnedCandidate -and ($facts.removal.payload.productPid1Verified -ne $true -or $facts.removal.payload.candidateReportAbsent -ne $true -or $facts.removal.execution.productRemoval.scope -ne 'candidateRemovalExecutionOnly' -or $facts.removal.execution.productRemoval.transactionFinalized -ne $false -or $facts.removal.execution.productRemoval.canExecute -ne $false -or $facts.removal.execution.productRemoval.assessment.removedChanges -ne 23)) { throw 'Removal did not execute directly as product PID1 with independent product assessment.' }
      if ($ValidateOwnedCandidate -and !$ValidateFixedProductEntry -and ($facts.removal.payload.productApkEntry -ne $true -or $facts.removal.payload.productApkEntryRefusals -ne 2 -or $facts.removal.payload.productApkSolverRefusals -ne 1 -or $facts.removal.payload.productRuntimeProtected -ne $true -or $facts.removal.payload.productRuntimeMutationRefusals -ne 4)) { throw 'Removal did not use the protected product APK entry with all misuse/solver/mutation refusals.' }
      if ($ValidateDurableCandidate -and $ValidateRemovalRecovery) { Assert-PrivateExecution $facts.removal.execution.privateExecution $facts.removal.persistentRecovery.receipt.planSha256 }
      if ($ValidateOwnedCandidate -and ($facts.removal.execution.privateExecution.candidateBaseline.manifestSha256 -ne $facts.removal.persistentRecovery.receipt.manifestSha256 -or $facts.removal.persistentRecovery.transactionBudget.initialPreparedHistory -ne $true)) { throw 'Removal did not verify its original prepared baseline.' }
      Assert-CandidateStorage $facts.removal.candidateStorageAfter
      if ($facts.removal.canExecute -ne $false -or $facts.removal.supervisorAssessment.removedChanges -ne 23 -or $facts.removal.supervisorAssessment.packagesAfter -ne 182 -or !$facts.removal.payload.simulationMatched -or !$facts.removal.selectedFilesAbsent -or !$facts.removal.startupLinksAbsent -or !$facts.removal.outerStateUnchanged -or !$facts.removal.controllerSettings.restored) { throw 'Candidate removal evidence incomplete.' }
      $facts.stateAfterRemoval = Invoke-Guest $hashCommand
      if ($facts.stateAfterRemoval -ne $facts.stateBefore) { throw 'Removal changed outer package/network state.' }
    }
    if ($hasCandidateStore) {
      if ($ValidateRecovery -and (!$facts.candidate.payload.serviceBinaryDamaged -or $facts.candidate.payload.damagedServiceExitCode -ne 47)) { throw 'Expected candidate service damage was not observed.' }
      $saved = if ($ValidateUpgradeRecovery) { $facts.upgrade.persistentRecovery } elseif ($ValidateRemovalRecovery) { $facts.removal.persistentRecovery } elseif ($ValidateRecovery -or $ValidateInstallRecovery) { $facts.candidate.persistentRecovery } else { $facts.candidate.persistentBackup }
      if ($ValidateDurableCandidate -and $ValidateRecovery -and !$DeferCandidateRecovery -and $saved.coordinatorHeldFromPreparation -ne $true) { throw 'Failure recovery reopened instead of retaining the preparation coordinator.' }
      if ($ValidateRecovery -and !$DeferCandidateRecovery -and (!$saved.preExecutionStateRestored -or !$saved.partialScriptEffectsAbsent)) { throw 'Failed candidate recovery incomplete.' }
      if ($ValidateRecovery -and !$DeferCandidateRecovery -and (!$saved.journalBound -or $saved.journalState -ne 'recoveryRequired' -or !$saved.successAndReplayBlocked)) { throw 'Failed candidate journal gate incomplete.' }
      if ($deferRestore) {
        if (!$saved.recoveryDeferred -or $saved.recoveryStarted -ne $false -or !$saved.journalBound -or $saved.journalState -ne 'applying') { throw 'Recovery was not interrupted before starting.' }
        $null = Invoke-Guest 'test ! -e /root/package-candidate-store/recovered-after-failure'
        $facts.recoveryAbsentBeforeTermination = $true
      }
      if (!$saved.allManifestObjectsVerified -or !$saved.apkStateIdentical -or !$saved.generatedHardlinksRestored -or !$saved.generatedInodeFlagsRestored -or $saved.canExecute -ne $false -or $saved.receipt.entries -lt 100 -or $saved.receipt.hardlinks -lt 1) { throw 'Persistent candidate validation incomplete.' }
      $manifestDigest = $saved.receipt.manifestSha256
      if (!$saved.transactionBudget.realAllocatedShortageRejected -or !$saved.transactionBudget.noBackupOrJournalMutationDuringShortage -or !$saved.transactionBudget.after.knownBudgetFits -or $saved.transactionBudget.short.knownBudgetFits -or $saved.transactionBudget.physicalReservation -ne $false -or $saved.transactionBudget.reconstructionCopies -ne $(if ($ValidateReservedStorage) { 4 } else { 3 })) { throw 'Combined persistent budget evidence incomplete.' }
      $planDigest = $saved.receipt.planSha256
      if ($ValidateReservedStorage -and ($saved.workspaceAssignment.planSha256 -ne $planDigest -or $saved.workspaceAssignment.reservationId -ne $reservationId -or $saved.workspaceAssignment.manifestSha256 -ne $reservationDigest)) { throw 'Workspace plan assignment not verified before execution.' }
      if ($requiresRecovery -and !$saved.serviceJournalBound) { throw 'Service baseline not bound to transaction.' }
      $serviceDigest = $saved.serviceBinding.fileSha256
      if ($serviceDigest -notmatch '^[0-9a-f]{64}$' -or $saved.serviceBinding.planSha256 -ne $planDigest -or $saved.serviceBinding.canExecute -ne $false) { throw 'Invalid trusted service observation binding.' }
      if ($manifestDigest -notmatch '^[0-9a-f]{64}$' -or $planDigest -notmatch '^[0-9a-f]{64}$') { throw 'Invalid trusted candidate digests.' }
      if ($ValidateServices -and !$deferRestore) {
        $serviceTrace = if ($TraceCandidate) { 'ELYSIUM_CANDIDATE_TRACE=1 ' } else { '' }
        $raw = ((& ssh @sshArguments "${workspaceSetting}${serviceTrace}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-services $manifestDigest $planDigest before" 2>&1) -join "`n").Trim()
        $serviceExit = $LASTEXITCODE
        foreach ($file in @('stdout.log','stderr.log','config.json','trace.json')) {
          & scp @scpArguments "root@127.0.0.1:/tmp/elysium-candidate-services-before/$file" "$evidence/services-before-$file" 2>$null
        }
        if ($serviceExit -ne 0) { throw "Restored services failed: $raw" }
        [IO.File]::WriteAllText("$evidence/candidate-services-before.json", $raw, $utf8)
        $facts.restoredServicesBefore = $raw | ConvertFrom-Json
        if ($facts.restoredServicesBefore.canExecute -ne $false -or !$facts.restoredServicesBefore.payload.sessionLifecycle -or !$facts.restoredServicesBefore.payload.daemonRestart -or !$facts.restoredServicesBefore.outerServicesUnchanged -or !$facts.restoredServicesBefore.controllerSettings.restored) { throw 'Restored services before reboot failed.' }
        if ($requiresRecovery -and (!$facts.restoredServicesBefore.recoveryJournal.unchanged -or !$facts.restoredServicesBefore.recoveryJournal.successAndReplayBlocked -or !$facts.restoredServicesBefore.recoveryInputs.coordinatorVerified -or $facts.restoredServicesBefore.recoveryInputs.scope -ne 'journalBoundPrivateReconstructionOnly' -or $facts.restoredServicesBefore.recoveryInputs.canExecute -ne $false -or $facts.restoredServicesBefore.recoveryInputs.serviceObservation.fileSha256 -ne $serviceDigest)) { throw 'Service recovery incorrectly changed transaction state.' }
      }
      if ($ValidateDurableCandidate) {
        $observationMode = if ($CandidateFault -ne 'none') { 'rejected-before' } else { 'before' }
        $raw = Invoke-Guest "${durableSetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --durable-candidate $observationMode $planDigest"
        [IO.File]::WriteAllText("$evidence/durable-candidate-before.json", $raw, $utf8)
        $facts.durableCandidateBefore = $raw | ConvertFrom-Json
        if ($facts.durableCandidateBefore.acknowledgedSync -ne $true -or $facts.durableCandidateBefore.canExecute -ne $false) { throw 'Durable candidate capture not acknowledged.' }
        Assert-CandidateStorage $facts.durableCandidateBefore.storage ($CandidateFault -ne 'none')
        if ($CandidateFault -ne 'none' -and $facts.durableCandidateBefore.readonlyWriteRejected -ne $true) { throw 'Failed candidate quarantine changed before termination.' }
        $originalReservation = $facts.candidate.candidateStorageBefore.registered.reservation
        if ($facts.durableCandidateBefore.assignment.planSha256 -ne $planDigest -or $facts.durableCandidateBefore.assignment.reservationId -ne $originalReservation.reservationId -or $facts.durableCandidateBefore.assignment.manifestSha256 -ne $originalReservation.manifestSha256 -or ($facts.durableCandidateBefore.assignment | ConvertTo-Json -Compress) -ne ($saved.candidateAssignment | ConvertTo-Json -Compress)) { throw 'Candidate plan assignment changed or missing.' }
        $expectedAssessment = if ($ValidateUpgrade) { $facts.upgrade.supervisorAssessment } elseif ($ValidateRemoval) { $facts.removal.supervisorAssessment } else { $facts.candidate.supervisorAssessment }
        $expectedHashes = @($expectedAssessment.stateHashes.PSObject.Properties)
        if ($expectedHashes.Count -ne 4) { throw 'Final supervisor APK observation missing.' }
        foreach ($entry in $expectedHashes) {
          if ($facts.durableCandidateBefore.stateHashes.($entry.Name) -ne $entry.Value) { throw 'Execution state changed since the final supervisor assessment.' }
        }
      }
      if ($ValidateOwnedCandidate) {
        $diagnosticMode = if ($ValidateUpgradeRecovery) { 'upgrade' } elseif ($ValidateRemovalRecovery) { 'remove' } else { 'install' }
        $diagnosticsBefore = Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-diagnostics $diagnosticMode"
        [IO.File]::WriteAllText("$evidence/candidate-diagnostics-before.json", $diagnosticsBefore, $utf8)
        $facts.candidateDiagnosticsBefore = $diagnosticsBefore | ConvertFrom-Json
        $expectedPhase = if ($ValidateRecovery -and $CandidateFault -eq 'postCommitWorkerKill') { 'running' } else { 'payloadStopped' }
        if ($facts.candidateDiagnosticsBefore.scope -ne 'disposableCandidateDiagnosticsOnly' -or $facts.candidateDiagnosticsBefore.canExecute -ne $false -or $facts.candidateDiagnosticsBefore.reports.bundle.phase -ne $expectedPhase) { throw 'Candidate diagnostics phase inconsistent with execution.' }
      }
      $facts.bootIdBefore = Invoke-Guest 'cat /proc/sys/kernel/random/boot_id'
      if ($CandidatePowerCut) {
        $seedRaw = ((& ssh @sshArguments "${ownedSetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --owned-workload-seed-reboot" 2>&1) -join "`n").Trim()
        $seedExit = $LASTEXITCODE
        [IO.File]::WriteAllText("$evidence/owned-workload-before-reboot.json", $seedRaw, $utf8)
        if ($seedExit -ne 77) { throw "Owned workload did not exit leaving live descendants: $seedRaw" }
        $facts.ownedWorkloadBeforeReboot = $seedRaw | ConvertFrom-Json
        $ownedBefore=$facts.ownedWorkloadBeforeReboot
        if ($ownedBefore.scope -ne 'disposableOwnedWorkloadBeforeReboot' -or $ownedBefore.workload.bootId -ne $facts.bootIdBefore -or $ownedBefore.liveDescendants -ne $true -or $ownedBefore.acknowledgedSync -ne $true -or $ownedBefore.canExecute -ne $false) { throw 'Owned workload reboot seed incomplete.' }
        # Force-stop only this test's QEMU process, without guest sync/reboot.
        # Both test disks persist. The frozen base image remains read-only backing.
        $facts.restartMode = 'qemuProcessForcedTerminationAfterAcknowledgedCapture'
        Stop-Process -Id $process.Id -Force
        $process.WaitForExit(5000) | Out-Null
        if (!$process.HasExited) { throw 'Original test QEMU did not exit.' }
        Move-Item -LiteralPath "$evidence/serial.log" -Destination "$evidence/serial-before-termination.log"
        # Keep a copy of this run's original host record with the pre-stop logs.
        Move-Item -LiteralPath "$evidence/known-hosts" -Destination "$evidence/known-hosts-before-termination"
        $process = Start-Process -FilePath $runtime.Qemu -ArgumentList ($quoted -join ' ') -RedirectStandardError "$evidence/qemu-restart-error.log" -WindowStyle Hidden -PassThru
      } else {
        $facts.restartMode = 'normalGuestReboot'
        $null = Invoke-Guest 'sync'
        & ssh @sshArguments 'reboot' 2>$null
      }
      $rebooted = $false
      $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
      while ((Get-Date) -lt $deadline) {
        if ($process.HasExited) { throw 'QEMU exited instead of rebooting.' }
        Start-Sleep -Milliseconds 500
        $bootId = ((& ssh @sshArguments 'cat /proc/sys/kernel/random/boot_id' 2>$null) -join '').Trim()
        if ($LASTEXITCODE -eq 0 -and $bootId -match '^[0-9a-f-]{36}$' -and $bootId -ne $facts.bootIdBefore) { $rebooted = $true; break }
      }
      if (!$rebooted) { throw 'Candidate guest reboot not observed.' }
      $facts.bootIdAfter = $bootId

      $null = Invoke-Guest 'test ! -e /tmp/elysium-package-candidate/rootfs'
      $facts.volatileCandidateMountpointGone = $true
      if (!$ValidateDurableCandidate) { $facts.volatileCandidateGone = $true }
      $candidateDevice = Get-CandidateDevice
      $facts.candidateDeviceAfterReboot = $candidateDevice
      $storeMount = if ($ValidateReservedStorage) { '/root/package-candidate-backing' } else { '/root/package-candidate-store' }
      $null = Invoke-Guest "mkdir -p $storeMount && mount -t ext4 -o nosuid,nodev,noexec $candidateDevice $storeMount"
      & scp @scpArguments $probePath 'root@127.0.0.1:/tmp/package-isolation-probe' 2>$null
      if ($LASTEXITCODE -ne 0 -or (Invoke-Guest 'sha256sum /tmp/package-isolation-probe | cut -d" " -f1') -ne $probeHash) { throw 'Reopen probe upload mismatch.' }
      $null = Invoke-Guest 'chmod 700 /tmp/package-isolation-probe'
      if ($ValidateOwnedCandidate) {
        if ($ValidateFixedProductEntry) {
          $executionDevices = Invoke-Guest 'for disk in /sys/block/vd*; do [ "$(cat "$disk/serial")" = ely-execution ] && [ "$(cat "$disk/size")" = 524288 ] && basename "$disk"; done; true'
          if ($executionDevices -notmatch '^vd[a-z]+$') { throw 'Execution diagnostic disk identity ambiguous.' }
          $null = Invoke-Guest "mount -t ext4 -o ro,nosuid,nodev,noexec /dev/$executionDevices /root/package-execution-backing"
        }
        $diagnosticsAfter = Invoke-Guest "ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-diagnostics $diagnosticMode"
        [IO.File]::WriteAllText("$evidence/candidate-diagnostics-after.json", $diagnosticsAfter, $utf8)
        if ($diagnosticsAfter -ne $diagnosticsBefore) { throw 'Candidate diagnostics changed across boot boundary.' }
        $facts.candidateDiagnosticsAfter = $diagnosticsAfter | ConvertFrom-Json
        if ($ValidateFixedProductEntry) { $null = Invoke-Guest 'umount /root/package-execution-backing' }
      }

      & scp @scpArguments $productPath 'root@127.0.0.1:/tmp/package-startup-elysiumd' 2>$null
      if ($LASTEXITCODE -ne 0) { throw 'Product startup binary upload failed.' }
      $facts.productStartupSha256 = Invoke-Guest 'sha256sum /tmp/package-startup-elysiumd | cut -d" " -f1'
      if ($facts.productStartupSha256 -ne $productHash) { throw 'Product startup binary hash mismatch.' }
      $null = Invoke-Guest 'chmod 700 /tmp/package-startup-elysiumd'

      if ($CandidatePowerCut) {
        $raw = Invoke-Guest 'ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --owned-workload-after-reboot'
        [IO.File]::WriteAllText("$evidence/owned-workload-after-reboot.json", $raw, $utf8)
        $facts.ownedWorkloadAfterReboot = $raw | ConvertFrom-Json
        $ownedAfter=$facts.ownedWorkloadAfterReboot
        $startupLog = Invoke-Guest 'cat /root/package-owned-reboot/product-server.log'
        [IO.File]::WriteAllText("$evidence/product-startup-after-reboot.log", $startupLog, $utf8)
        if ($ownedAfter.productStartup.recoveryRequired -ne 1 -or $ownedAfter.productStartup.canExecute -ne $false -or $ownedAfter.productStartup.readOnly -ne $true) { throw 'Post-reboot product startup recovery missing.' }
        if ($ownedAfter.scope -ne 'disposableOwnedWorkloadAfterReboot' -or $ownedAfter.bootId -ne $facts.bootIdAfter -or $ownedAfter.originalRecordSha256 -ne $ownedBefore.recordSha256 -or ($ownedAfter.workload | ConvertTo-Json -Compress) -ne ($ownedBefore.workload | ConvertTo-Json -Compress) -or $ownedAfter.journalState -ne 'recoveryRequired' -or $ownedAfter.canExecute -ne $false) { throw 'Owned workload reboot recovery identity changed.' }
        foreach ($field in @('unprovisionedRootRejected','oldInodeNotAdopted','conflictingGroupPreserved','proofRevalidated','coordinatorAndHistoryHeld','preRebootFilesRestored')) { if ($ownedAfter.$field -ne $true) { throw "Owned workload reboot $field failed." } }
      }
      if ($ValidateDurableCandidate) {
        $raw = Invoke-Guest "${durableSetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --durable-candidate after $planDigest"
        [IO.File]::WriteAllText("$evidence/durable-candidate-after.json", $raw, $utf8)
        $facts.durableCandidateAfter = $raw | ConvertFrom-Json
        $observed = $facts.durableCandidateAfter
        if ($observed.scope -ne 'disposableDurableCandidateObservationOnly' -or $observed.canExecute -ne $false -or $observed.readonlyWriteRejected -ne $true -or $observed.storage.readonly -ne $true -or $observed.storage.capacityBytes -ne $facts.durableCandidateBefore.storage.capacityBytes -or $observed.storage.capacityInodes -ne 16384 -or ($observed.stateHashes | ConvertTo-Json -Compress) -ne ($facts.durableCandidateBefore.stateHashes | ConvertTo-Json -Compress)) { throw 'Durable execution state changed after forced termination or reopened writable.' }
        if ($observed.tree.scope -ne 'quiescentCandidateContentsObservationOnly' -or $observed.tree.canExecute -ne $false -or $observed.tree.planSha256 -ne $planDigest -or $observed.tree.manifestSha256 -notmatch '^[0-9a-f]{64}$' -or ($observed.tree | ConvertTo-Json -Compress) -ne ($facts.durableCandidateBefore.tree | ConvertTo-Json -Compress)) { throw 'Durable execution contents or attributes changed after termination.' }
        if (($observed.assignment | ConvertTo-Json -Compress) -ne ($facts.durableCandidateBefore.assignment | ConvertTo-Json -Compress) -or $observed.storage.registered.role -ne 'candidate' -or $observed.storage.registered.wrongBackingAndModeRejected -ne $true -or $observed.storage.registered.mount.scope -ne 'registeredCandidateMountObservationOnly' -or $observed.storage.registered.reservation.manifestSha256 -ne $originalReservation.manifestSha256 -or $observed.storage.registered.reservation.reservationId -ne $originalReservation.reservationId -or $observed.storage.registered.reservation.allocatedBytes -lt 134217728) { throw 'Candidate registration did not survive restart.' }
        $facts.durableExecutionStateRetained = $true
      }
      if ($ValidateReservedStorage) {
        $raw = Invoke-Guest "${ownedSetting}${privateJournalSetting}${privateApplyingSetting}ELYSIUM_RESERVED_ID=$reservationId ELYSIUM_RESERVED_MANIFEST=$reservationDigest ELYSIUM_RESERVED_PLAN=$planDigest ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --reserved-recovery reopen"
        [IO.File]::WriteAllText("$evidence/reserved-storage-after.json", $raw, $utf8)
        $facts.reservedStorageAfter = $raw | ConvertFrom-Json
        if ($facts.reservedStorageAfter.reservation.manifestSha256 -ne $reservationDigest -or $facts.reservedStorageAfter.reservation.reservationId -ne $reservationId -or $facts.reservedStorageAfter.reservation.canExecute -ne $false -or $facts.reservedStorageAfter.registryVerified -ne $true -or $facts.reservedStorageAfter.privateMountLifecycle.parentNamespaceUnchanged -ne $true -or $facts.reservedStorageAfter.privateMountLifecycle.loopsDetached -ne $true -or $facts.reservedStorageAfter.privateMountLifecycle.canExecute -ne $false -or $facts.reservedStorageAfter.mountVerification.scope -ne 'registeredRecoveryMountObservationOnly' -or $facts.reservedStorageAfter.mountVerification.canExecute -ne $false -or $facts.reservedStorageAfter.wrongBackingAndSubdirectoryRejected -ne $true -or $facts.reservedStorageAfter.assignment.planSha256 -ne $planDigest -or $facts.reservedStorageAfter.assignment.reservationId -ne $reservationId) { throw 'Workspace reservation identity changed.' }
        if ($requiresRecovery -and $deferRestore -and $facts.reservedStorageAfter.privateMountLifecycle.privateReconstruction.unreconciledRejected -ne $true) { throw 'Private recovery admitted unreconciled transaction.' }
        if (!$facts.reservedStorageAfter.outerEnospc -or $facts.reservedStorageAfter.outerAvailableBytes -ne 0 -or $facts.reservedStorageAfter.backingAllocatedBytes -lt 201326592) { throw 'Reserved recovery allocation lost after reboot.' }
      }
      $raw = Invoke-Guest "${ownedSetting}${workspaceSetting}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-reopen $manifestDigest $planDigest $serviceDigest"
      [IO.File]::WriteAllText("$evidence/candidate-reboot.json", $raw, $utf8)
      $report = $raw | ConvertFrom-Json
      if (!$report.serviceComparison.matchesExceptProcessIds -or $report.serviceComparison.canExecute -ne $false -or $report.serviceComparison.healthVerified -ne $false -or $report.serviceBinding.fileSha256 -ne $serviceDigest) { throw 'Persistent service observation not verified after interruption.' }
      if (!$report.allManifestObjectsVerified -or !$report.apkStateIdentical -or !$report.generatedHardlinksRestored -or !$report.generatedInodeFlagsRestored -or !$report.planBound -or $report.canExecute -ne $false -or $report.receipt.manifestSha256 -ne $manifestDigest -or $report.receipt.entries -ne $saved.receipt.entries) { throw 'Candidate reboot reconstruction failed.' }
      if ($ValidateReservedStorage -and $requiresRecovery -and ($report.recoveryInputs.mountedWorkspace.scope -ne 'registeredRecoveryMountObservationOnly' -or $report.recoveryInputs.mountedWorkspace.canExecute -ne $false)) { throw 'Registered recovery mount not verified during reconstruction.' }
      if ($requiresRecovery -and (!$report.recoveryInputs.coordinatorVerified -or $report.recoveryInputs.scope -ne 'journalBoundPrivateReconstructionOnly' -or $report.recoveryInputs.canExecute -ne $false -or $report.recoveryInputs.serviceObservation.fileSha256 -ne $serviceDigest -or $report.recoveryInputs.backup.manifestSha256 -ne $manifestDigest)) { throw 'Product recovery input scope not verified.' }
      if ($requiresRecovery -and (!$report.journalBound -or !$report.serviceJournalBound -or $report.journalState -ne 'recoveryRequired')) { throw 'Reopened candidate journal gate incomplete.' }
      if ($requiresRecovery -and (!$report.preExecutionStateRestored -or !$report.partialScriptEffectsAbsent -or !$report.successAndReplayBlocked)) { throw 'Reopened failure-state recovery incomplete.' }
      if ($deferRestore -and $report.journalStateBeforeReconcile -ne 'applying') { throw 'Recovery did not resume from durable Applying.' }
      if ($ValidateRemovalRecovery -and !$report.removedFilesAndStartupLinksRestored) { throw 'Removed service files/startup links were not restored.' }
      if ($ValidateUpgradeRecovery -and !$report.upgradedPackageAndConfigurationRestored) { throw 'Original package version and user configuration were not restored.' }
      $facts.persistentCandidateReboot = $report
      if ($ValidateServices) {
        $serviceTrace = if ($TraceCandidate) { 'ELYSIUM_CANDIDATE_TRACE=1 ' } else { '' }
        $raw = ((& ssh @sshArguments "${workspaceSetting}${serviceTrace}ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --candidate-services $manifestDigest $planDigest after" 2>&1) -join "`n").Trim()
        $serviceExit = $LASTEXITCODE
        foreach ($file in @('stdout.log','stderr.log','config.json','trace.json')) {
          & scp @scpArguments "root@127.0.0.1:/tmp/elysium-candidate-services-after/$file" "$evidence/services-after-$file" 2>$null
        }
        if ($serviceExit -ne 0) { throw "Restored services after reboot failed: $raw" }
        [IO.File]::WriteAllText("$evidence/candidate-services-after.json", $raw, $utf8)
        $facts.restoredServicesAfter = $raw | ConvertFrom-Json
        if ($facts.restoredServicesAfter.canExecute -ne $false -or !$facts.restoredServicesAfter.payload.sessionLifecycle -or !$facts.restoredServicesAfter.payload.daemonRestart -or !$facts.restoredServicesAfter.outerServicesUnchanged -or !$facts.restoredServicesAfter.controllerSettings.restored -or $facts.restoredServicesAfter.manifestSha256 -ne $manifestDigest) { throw 'Restored services after reboot failed.' }
        if ($requiresRecovery -and (!$facts.restoredServicesAfter.recoveryJournal.unchanged -or !$facts.restoredServicesAfter.recoveryJournal.successAndReplayBlocked -or !$facts.restoredServicesAfter.recoveryInputs.coordinatorVerified -or $facts.restoredServicesAfter.recoveryInputs.scope -ne 'journalBoundPrivateReconstructionOnly' -or $facts.restoredServicesAfter.recoveryInputs.canExecute -ne $false -or $facts.restoredServicesAfter.recoveryInputs.serviceObservation.fileSha256 -ne $serviceDigest)) { throw 'Reboot service recovery incorrectly changed transaction state.' }
        if ($ValidateUpgradeRecovery -and (!$facts.restoredServicesAfter.payload.application.healthAfterRestart -or !$facts.restoredServicesAfter.payload.application.terminatedListenerClosed -or !$facts.restoredServicesAfter.payload.application.loopbackOnly)) { throw 'Restored upgraded application health evidence incomplete.' }
        if ($ValidateUpgradeRecovery) {
          $managed = $facts.restoredServicesAfter.payload.application.procd
          if (!$managed.managedStart -or !$managed.crashRespawn -or !$managed.managedRestart -or !$managed.managedStop -or !$managed.listenerClosed -or !$managed.emptyRegistry -or !$managed.privateBus -or !$managed.standaloneNonPid1 -or !$managed.failedReplacementRejected -or !$managed.configurationRestored -or $managed.canExecute -ne $false) { throw 'Restored native procd lifecycle evidence incomplete.' }
        }
      }
      $facts.stateAfterReboot = Invoke-Guest $hashCommand
      $facts.networkConfigAfterReboot = Invoke-Guest 'cat /etc/config/network'
      if ($facts.stateAfterReboot -ne $facts.stateBefore) { throw 'Outer package/network state changed after candidate reboot.' }
      if ($ValidateReservedStorage) {
        $raw = Invoke-Guest "${ownedSetting}${privateJournalSetting}${privateApplyingSetting}ELYSIUM_RESERVED_ID=$reservationId ELYSIUM_RESERVED_MANIFEST=$reservationDigest ELYSIUM_RESERVED_PLAN=$planDigest ELYSIUM_ISOLATION_GUEST=disposable-qemu /tmp/package-isolation-probe --reserved-recovery inspect"
        [IO.File]::WriteAllText("$evidence/reserved-storage-complete.json", $raw, $utf8)
        $facts.reservedStorageComplete = $raw | ConvertFrom-Json
        if ($facts.reservedStorageComplete.reservation.manifestSha256 -ne $reservationDigest -or $facts.reservedStorageComplete.reservation.reservationId -ne $reservationId -or $facts.reservedStorageComplete.reservation.canExecute -ne $false -or $facts.reservedStorageComplete.registryVerified -ne $true -or $facts.reservedStorageComplete.privateMountLifecycle.parentNamespaceUnchanged -ne $true -or $facts.reservedStorageComplete.privateMountLifecycle.loopsDetached -ne $true -or $facts.reservedStorageComplete.privateMountLifecycle.canExecute -ne $false -or $facts.reservedStorageComplete.mountVerification.scope -ne 'registeredRecoveryMountObservationOnly' -or $facts.reservedStorageComplete.mountVerification.canExecute -ne $false -or $facts.reservedStorageComplete.wrongBackingAndSubdirectoryRejected -ne $true -or $facts.reservedStorageComplete.assignment.planSha256 -ne $planDigest -or $facts.reservedStorageComplete.assignment.reservationId -ne $reservationId) { throw 'Workspace reservation identity changed.' }
        if ($requiresRecovery -and ($facts.reservedStorageComplete.privateRestoredStateMatches -ne $true -or $facts.reservedStorageComplete.privateMountLifecycle.privateReconstruction.replay.existingDestinationRejected -ne $true -or $facts.reservedStorageComplete.privateMountLifecycle.privateReconstruction.reconstructed.scope -ne 'privateMountedReconstructionOnly')) { throw 'Private worker reconstruction or replay guard incomplete.' }
        if ($requiresRecovery) {
          $privateRecovery = $facts.reservedStorageComplete.privateMountLifecycle.privateReconstruction.reconstructed
          if ($privateRecovery.recoveryInputs.recordSha256 -ne $report.recoveryInputs.recordSha256 -or $privateRecovery.restored.manifestSha256 -ne $manifestDigest -or $privateRecovery.planSha256 -ne $planDigest -or $privateRecovery.canExecute -ne $false) { throw 'Private reconstruction changed journal or baseline.' }
        }

        if (!$facts.reservedStorageComplete.outerEnospc -or $facts.reservedStorageComplete.outerAvailableBytes -ne 0 -or $facts.reservedStorageComplete.backingAllocatedBytes -lt 201326592 -or $facts.reservedStorageComplete.canExecute -ne $false) { throw 'Reserved recovery allocation lost during reconstruction/services.' }
      }
      $null = Invoke-Guest 'sync; umount /root/package-candidate-store'
      if ($ValidateReservedStorage) { $null = Invoke-Guest 'umount /root/package-candidate-backing' }
    }
    }
  }
}
catch {
  $runError = $_.Exception.Message
  if ($ValidateCandidate -and $process -and !$process.HasExited) {
    # Trusted outer fixture files only; never follow files inside the candidate.
    foreach ($file in @('stdout.log','stderr.log','config.json')) {
      & scp @scpArguments "root@127.0.0.1:/tmp/elysium-package-candidate/$file" "$evidence/failed-candidate-$file" 2>$null
    }
  }
}
finally {
  if ($ValidateCandidate -and $process -and !$process.HasExited) {
    foreach ($phaseMode in @('install','upgrade','remove')) {
      try { & scp @scpArguments "root@127.0.0.1:/root/package-worker-$phaseMode.trace" "$evidence/worker-$phaseMode.trace" 2>$null | Out-Null } catch { }
    }
  }
  if ($process -and !$process.HasExited) { Stop-Process -Id $process.Id -Force; $process.WaitForExit(5000) | Out-Null }
  $baseAfter = (Get-FileHash $imagePath -Algorithm SHA256).Hash.ToLowerInvariant()
  if ($baseBefore -ne $baseAfter) { $runError = 'Base image changed.' }
  $result = [ordered]@{
    schemaVersion=1; id=$(if ($ValidateCandidate) {'STAGE6-PACKAGE-CANDIDATE-001'} else {'STAGE6-PACKAGE-ISOLATION-003'}); status=$(if ($runError) {'FAIL'} else {'PASS'});
    recordedAt=(Get-Date -Format o); error=$runError; probeSha256=$probeHash;
    baseImageSha256Before=$baseBefore; baseImageSha256After=$baseAfter; facts=$facts
  }
  [IO.File]::WriteAllText("$evidence/result.json", ($result | ConvertTo-Json -Depth 30), $utf8)
}
if ($runError) { throw "$runError Evidence: $evidence" }
[pscustomobject]@{ Status='PASS'; Evidence=$evidence; IsolationChecks=@($facts.probe.isolation.payload.checks).Count; ResourceChecks=@($facts.probe.resources.checks).Count; NativeChecks=@($facts.probe.native.payload.checks).Count }
