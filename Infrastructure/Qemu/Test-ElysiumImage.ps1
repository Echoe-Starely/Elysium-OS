[CmdletBinding()]
param([Parameter(Mandatory)][string]$ImageManifest,[switch]$WaitForBrowser,[switch]$ValidateGateway,[switch]$ValidateSingleWan,[switch]$ValidatePppoe,[ValidateRange(1,20)][int]$PppoeSamples=20,[switch]$ValidatePppoeFaults,[switch]$ValidateAb,[switch]$ValidateUpdate,[string]$UpdateManifest,[switch]$ValidateUpdateStatus,[string]$UpdateStatusPackageManifest,[string]$UpdateStatusPayloadReceipt,[switch]$ValidateUpdateCoordination,[string]$UpdateCoordinationProbe,[switch]$ValidateUpdateData,[string]$UploadManifest,[switch]$ValidateUpdateTasks,[switch]$ValidateDataGrowth,[switch]$ValidateRemoteUpdate,[switch]$ValidateSecureDefault,[string]$FixtureSshKey,[string]$SecureUpdateManifest,[switch]$ValidateHomeNetwork,[string]$HomeUpdateManifest,[switch]$ValidateApplicationData,[switch]$ValidateContainerRuntime,[switch]$ValidateLegacyContainerCapability,[switch]$ValidateBrowserPppoe,[switch]$ObservePppoeForwarding,[switch]$ProbeStaticPppoeWanZone,[switch]$ValidatePppoeAfterUpdate,[switch]$ValidatePppoePreservingUpdate,[switch]$ValidateExtendedNetworkConfiguration,[string]$ExtendedConfigurationPayloadReceipt,[switch]$ValidateConfigurationInheritanceFallback,[switch]$ValidateNativeDdns,[switch]$ValidateDdnsProviders,[switch]$ValidateMultiWanStartup,[switch]$ValidateConfigurationBackup,[switch]$ValidateConfigurationRestore,[string]$RestoreUpdateManifest,[switch]$ValidateConfigurationBackupApi,[switch]$ValidateStorageFiles,[switch]$ValidateStorageDownload,[switch]$ValidateStorageUpload,[switch]$ValidateStorageDirectories,[switch]$ValidateStorageMove,[switch]$ValidateBootRecovery,[switch]$ValidateManagementRestart,[switch]$ValidateConfigurationRestoreApi,[switch]$ValidateConsoleSafeBoot,[switch]$ValidateBootDiagnostics,[switch]$ValidateContainerIsolation,[switch]$ValidateStorageRecycle,[switch]$ValidateLargeFiles,[switch]$ValidateStorageRemoval,[switch]$ValidateStoragePage,[switch]$ValidateUploadSpace,[switch]$ValidateUploadSpaceAfterUpdate,[switch]$ValidateStorageUsage,[switch]$ValidateOfflineFirstBoot,[switch]$ValidateStorageRange,[switch]$ValidateUploadReserve,[switch]$ValidateChatCompatibility,[switch]$ValidateStorageDisks,[switch]$ValidateStorageFilesystem,[string]$FilesystemSample,[switch]$ValidateStorageExternal,[switch]$ValidateStorageExternalDownload,[switch]$ValidateStorageImport,[switch]$ValidateContainerControl,[switch]$ValidateContainerDeployment)
if($ValidateContainerDeployment -and !$ValidateContainerControl){throw "Container deployment requires the signed container control fixture."}
if($ValidateContainerControl -and !$ValidateContainerRuntime){throw 'Container control requires the expanded Data and signed runtime fixture.'}
if($ValidateStorageImport -and (!$ValidateStorageFilesystem -or !$ValidateGateway -or $ValidateStorageExternal -or $ValidateStorageExternalDownload -or $ValidateStorageUpload)){throw 'File import requires its dedicated secure filesystem fixture.'}
if($ValidateStorageExternalDownload -and !$ValidateStorageExternal){throw 'External download requires the native external file browsing fixture.'}
if($ValidateStorageExternal -and (!$ValidateStorageFilesystem -or !$ValidateGateway)){throw 'External files require the checked read-only filesystem fixture and gateway.'}
if($ValidateStorageFilesystem -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or !$FilesystemSample -or $ValidateStorageDisks -or $ValidateStorageUsage -or $ValidateStorageRange -or $ValidateUploadReserve)){throw 'Filesystem preview requires its dedicated factory and checked ext4 sample.'}
if($ValidateStorageDisks -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or !$ValidateGateway -or $ValidateStorageUsage -or $ValidateUploadReserve -or $ValidateStorageRange)){throw 'Disk inventory requires its own signed-update factory fixture.'}
if($ValidateChatCompatibility -and (!$FixtureSshKey -or !$ValidateGateway -or $ValidateSecureDefault -or $ValidateUpdate -or $ValidateContainerRuntime -or $ValidateContainerIsolation)){throw 'Chat compatibility requires its isolated keyed and installed gateway fixture.'}
if($ValidateUploadReserve -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or $ValidateStorageUsage -or $ValidateStorageRange -or $ValidateUploadSpace -or $ValidateStorageUpload)){throw 'Upload reserve requires its own secure fixture with a signed update.'}
if($ValidateStorageRange -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or $ValidateStorageUsage)){throw 'Storage range tests require their own secure fixture with a signed update.'}
if($ValidateOfflineFirstBoot -and (!$ValidateSecureDefault -or !$ValidateGateway)){throw 'Offline first boot requires the secure wired gateway fixture.'}
if($ValidateStorageUsage -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or $ValidateLargeFiles -or $ValidateStorageRecycle -or $ValidateStoragePage -or $ValidateUploadSpace -or $ValidateStorageUpload)){throw "Storage usage requires its dedicated signed update fixture."}
if($ValidateUploadSpaceAfterUpdate -and !$ValidateUploadSpace){throw 'Deferred space admission requires its parent fixture.'}
if($ValidateUploadSpace -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or $ValidateStorageUpload)){throw 'Upload space admission requires its dedicated default-off fixture.'}
if($ValidateStoragePage -and $ValidateStorageUpload){throw 'Directory pages require their dedicated file fixture.'}
if($ValidateStoragePage -and (!$ValidateSecureDefault -or !$SecureUpdateManifest)){throw 'Directory pages require the default-off signed-update fixture.'}
if($ValidateStorageRemoval -and !$ValidateStorageRecycle){throw 'Recycle removal requires the file recycle fixture.'}
if($ValidateLargeFiles -and (!$ValidateSecureDefault -or !$SecureUpdateManifest)){throw 'Large transfers require the default-off signed-update fixture.'}
if($ValidateStorageRecycle -and (!$ValidateSecureDefault -or !$SecureUpdateManifest)){throw 'File recycling requires the default-off signed-update fixture.'}
if($ValidateStorageMove -and !$ValidateStorageDirectories){throw 'File moves require the native folder fixture.'}
if($ValidateStorageDirectories -and !$ValidateStorageUpload){throw 'Native folders require the authenticated upload fixture.'}
if($ValidateStorageUpload -and (!$ValidateSecureDefault -or !$SecureUpdateManifest)){throw 'File upload requires the default-off signed-update fixture.'}
if($ValidateStorageDownload -and !$ValidateStorageFiles){throw 'File transfer validation requires the installed file fixture.'}
if($ValidateStorageFiles -and (!$ValidateGateway -or !$FixtureSshKey -or $ValidateUpdate -or $ValidateUpdateStatus -or $ValidateHomeNetwork -or $ValidateSecureDefault -or $ValidateConfigurationRestore)){throw 'File listing requires its dedicated keyed gateway fixture.'}
if($ValidateConfigurationBackupApi -and !$ValidateSecureDefault){throw 'Recovery point API validation requires the default-off image.'}
if($ValidateConfigurationRestore -and (!$ValidateGateway -or !$FixtureSshKey -or !$RestoreUpdateManifest -or $ValidateUpdate -or $ValidateUpdateStatus -or $ValidatePppoe -or $ValidateBrowserPppoe -or $ValidateSingleWan -or $ValidateAb -or $ValidateHomeNetwork -or $ValidateSecureDefault -or $ValidateMultiWanStartup -or $ValidateDdnsProviders)){throw 'Configuration restore requires its dedicated keyed gateway and signed update fixture.'}
if($ValidateConfigurationBackup -and (!$ValidateGateway -or !$FixtureSshKey -or !$ValidateUpdateStatus -or !$ValidateUpdateTasks -or $ValidateSecureDefault)){throw 'Configuration backup requires a keyed signed-update fixture.'}
if($ValidateMultiWanStartup -and (!$ValidateGateway -or !$FixtureSshKey -or $ValidateSecureDefault -or $ValidatePppoe -or $ValidateSingleWan -or $ValidateUpdateStatus -or $ValidateUpdate -or $ValidateHomeNetwork -or $ValidateDdnsProviders)){throw 'Multi-WAN startup requires a dedicated keyed gateway fixture.'}
if($ValidateDdnsProviders -and (!$ValidateGateway -or !$FixtureSshKey -or $ValidateSecureDefault -or $ValidatePppoe -or $ValidateSingleWan -or $ValidateUpdateStatus -or $ValidateUpdate -or $ValidateHomeNetwork)){throw 'DDNS providers require a dedicated keyed gateway fixture.'}
if($ValidateNativeDdns -and (!$ValidateExtendedNetworkConfiguration -or !$ValidateUpdateStatus)){throw 'Native DDNS requires the keyed extended configuration signed task fixture.'}
if($ValidateConfigurationInheritanceFallback -and !$ValidateExtendedNetworkConfiguration){throw 'Inheritance fallback requires its extended configuration fixture.'}
if($ValidateBootRecovery -and (!$ValidateUpdateStatus -or !$ValidateUpdateTasks -or !$FixtureSshKey -or !$ValidateGateway -or $ValidateSecureDefault)){throw 'Boot recovery requires a keyed legacy signed-upgrade gateway fixture.'}
if($ValidateManagementRestart -and (!$ValidateSecureDefault -or !$SecureUpdateManifest)){throw 'Management restart requires the factory validation with a signed candidate.'}
if($ValidateConfigurationRestoreApi -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or $ValidateConfigurationBackupApi -or $ValidateManagementRestart)){throw 'Restore API requires its dedicated default-off gateway image and signed candidate.'}
if($ValidateConsoleSafeBoot -and (!$ValidateSecureDefault -or !$SecureUpdateManifest -or $ValidateManagementRestart -or $ValidateConfigurationRestoreApi)){throw 'Console safe boot requires the default-off factory validation with a signed candidate.'}
if($ValidateBootDiagnostics -and (!$ValidateGateway -or !$FixtureSshKey -or $ValidateSecureDefault -or $ValidateUpdate -or $ValidateUpdateStatus)){throw 'Boot diagnostics requires its dedicated keyed isolated gateway fixture.'}
if($ValidateContainerIsolation -and (!$ValidateGateway -or !$FixtureSshKey -or $ValidateSecureDefault -or $ValidateUpdate -or $ValidateUpdateStatus)){throw 'Container isolation requires its dedicated keyed isolated gateway fixture.'}
$ErrorActionPreference='Stop'
if($ValidateExtendedNetworkConfiguration -and (!$ValidateUpdateTasks -or !$FixtureSshKey -or !$ExtendedConfigurationPayloadReceipt)){throw 'Extended configuration requires its keyed signed HTTP task fixture.'}
if($ValidateSingleWan -and !$ValidateGateway){throw 'Single WAN validation requires the isolated gateway fixture.'}
if($ValidatePppoe -and !$ValidateGateway){throw 'PPPoE validation requires the isolated gateway fixture.'}
if($ValidatePppoeAfterUpdate -and (!$ValidatePppoe -or !$ValidateUpdateStatus -or !$ValidateUpdateTasks -or !$UploadManifest -or !$FixtureSshKey -or $ProbeStaticPppoeWanZone)){throw 'Upgraded PPPoE validation requires a dedicated signed HTTP task fixture without test rule injection.'}
if($ValidatePppoePreservingUpdate -and !$ValidatePppoeAfterUpdate){throw 'PPP-preserving upgrade requires the signed HTTP post-update PPPoE fixture.'}
if(($ValidatePppoeFaults -or $ObservePppoeForwarding) -and !$ValidatePppoe){throw 'PPP failure and forwarding observations require the PPPoE fixture.'}
if($ProbeStaticPppoeWanZone -and (!$ValidatePppoe -or !$ObservePppoeForwarding -or !$FixtureSshKey)){throw 'The PPPoE WAN-zone experiment requires the isolated keyed forwarding fixture.'}
if($ValidateBrowserPppoe -and (!$ValidateGateway -or !$FixtureSshKey -or $ValidatePppoe -or $WaitForBrowser -or $ValidateSecureDefault)){throw 'Browser PPPoE requires a dedicated keyed gateway fixture.'}
if($ValidateUpdate -and (!$ValidateGateway -or !$UpdateManifest -or $ValidateAb -or $ValidatePppoe -or $ValidateSingleWan)){throw 'System update validation requires its signed manifest and dedicated gateway fixture.'}
if($ValidateUpdateStatus -and (!$ValidateGateway -or $ValidateUpdate -or $ValidateAb -or ($ValidatePppoe -and !$ValidatePppoeAfterUpdate) -or $ValidateSingleWan -or !$UpdateStatusPackageManifest -or !$UpdateStatusPayloadReceipt)){throw 'Update status validation requires its dedicated gateway fixture, package and extracted payload receipts.'}
if($ValidateUpdateCoordination -and (!$ValidateUpdateStatus -or !$UpdateManifest -or !$UpdateCoordinationProbe)){throw 'Update coordination requires its status/update fixture and separately built lock probe.'}
if($ValidateUpdateData -and (!$ValidateUpdateStatus -or !$UpdateManifest -or $ValidateUpdateCoordination)){throw 'Data validation requires its own status/update fixture.'}
if($UploadManifest -and (!$ValidateUpdateStatus -or $UpdateManifest)){throw 'Upload validation requires a fresh update-status fixture.'}
if($ValidateUpdateTasks -and !$UploadManifest){throw 'Update task validation requires a signed upload fixture.'}
if($ValidateDataGrowth -and !$ValidateUpdateStatus){throw 'Data growth validation requires its native status fixture.'}
if($ValidateRemoteUpdate -and (!$ValidateUpdateTasks -or !$ValidateDataGrowth)){throw 'Remote update requires the signed task and expanded Data fixture.'}
if($ValidateContainerRuntime -and (!$ValidateUpdateStatus -or !$ValidateDataGrowth -or !$ValidateUpdateTasks -or !$FixtureSshKey -or $ValidateHomeNetwork)){throw 'Container runtime requires its keyed expanded Data and full HTTP signed task fixture.'}
if($ValidateApplicationData -and (!$ValidateUpdateStatus -or !$ValidateDataGrowth -or !$ValidateUpdateTasks -or !$FixtureSshKey -or $ValidateHomeNetwork)){throw 'Application data requires its keyed expanded Data and signed HTTP task fixture.'}
if($ValidateHomeNetwork -and (!$ValidateGateway -or !$FixtureSshKey -or !$HomeUpdateManifest -or $ValidateSecureDefault -or $ValidateUpdateStatus -or $ValidateUpdate -or $ValidatePppoe -or $ValidateAb -or $ValidateSingleWan)){throw 'Home network requires its dedicated keyed gateway and signed update fixture.'}
if($ValidateSecureDefault -and (!$ValidateGateway -or $ValidateUpdateStatus -or $ValidateUpdate -or $ValidateAb -or $ValidatePppoe -or $FixtureSshKey)){throw 'Secure default requires its dedicated gateway fixture without SSH keys.'}
if($ValidateLegacyContainerCapability -and (!$ValidateSecureDefault -or !$SecureUpdateManifest)){throw 'Legacy container capability validation requires a secure factory upgrade.'}
$project=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
. (Join-Path $PSScriptRoot 'QemuArtifactBudget.ps1')
$main=Assert-QemuArtifactBudget -ProjectRoot $project
$nested=Assert-QemuArtifactBudget -ProjectRoot (Join-Path $project '.tmp/service-release-runtime-220/third-full-attempt/view')
if($main.AllocatedBytes+$nested.AllocatedBytes -gt $main.MaximumEvidenceBytes){throw 'Combined QEMU evidence requires cleanup.'}
if(Get-Process qemu-system-x86_64 -ErrorAction SilentlyContinue){throw 'Another QEMU run is active.'}
$manifestPath=(Resolve-Path -LiteralPath $ImageManifest).ProviderPath
$manifest=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if($ValidateUpdate -and $manifest.layout.bootMetadata -cne 'split-env-v1'){throw 'System update requires split boot metadata.'}
if($ValidateUpdateStatus -and $manifest.layout.bootMetadata -cne 'split-env-v1'){throw 'Update status requires split boot metadata.'}
if($ValidateAb -and ($manifest.layout.layout -cne 'elysium-ab-v1-development' -or $ValidateGateway)){throw 'A/B boot validation requires its dedicated development layout and baseline first-boot flow.'}
if($ValidateDataGrowth -and !$manifest.layout.dataGrowth){throw 'Data growth requires its explicit factory policy.'}
if($ValidateSecureDefault -and ($manifest.sshDefault -cne 'disabled' -or $manifest.PSObject.Properties.Name -contains 'fixtureAccess')){throw 'Secure default validation requires the default-off factory.'}
if($ValidateChatCompatibility -and (!($manifest.PSObject.Properties.Name -contains 'fixtureAccess') -or !$manifest.installation.dataPartitionExpanded -or $manifest.image.bytes -ne 8GB)){throw 'Chat compatibility must use the dedicated expanded test-keyed file target.'}
if(($manifest.PSObject.Properties.Name -contains 'fixtureAccess') -and !$FixtureSshKey){throw 'Fixture access requires its explicit private test key.'}
$image=(Resolve-Path -LiteralPath (Join-Path (Split-Path -Parent $manifestPath) $manifest.image.filename)).ProviderPath
function Digest([string]$Path){(Get-FileHash -LiteralPath $Path).Hash.ToLowerInvariant()}
if($manifest.status -cne 'BUILT' -or !$manifest.development -or (Digest $image) -cne $manifest.image.sha256){throw 'Unverified development image.'}
$base=(Resolve-Path -LiteralPath (Join-Path $project '.tmp/qemu/images/openwrt-25.12.5-x86-64-generic-ext4-combined-efi.img')).ProviderPath
$baseHash=Digest $base
$runtime=& (Join-Path $PSScriptRoot 'Resolve-QemuRuntime.ps1')
$case=Join-Path $project ('.tmp/qemu/evidence/elysium-image-'+(Get-Date -Format 'yyyyMMdd-HHmmss'))
$null=[IO.Directory]::CreateDirectory($case)
$inputDirectory=Join-Path $case 'inputs'
$null=[IO.Directory]::CreateDirectory($inputDirectory)
$sourceHashes=[ordered]@{}
foreach($name in @('Test-ElysiumImage.ps1','ElysiumImageGateway.ps1','ElysiumImageSingleWan.ps1','ElysiumImagePppoe.ps1','ElysiumImagePppoeFaults.ps1','ElysiumImageAb.ps1','ElysiumImageUpdate.ps1','ElysiumImageUpdateStatus.ps1','ElysiumImageUpdateCoordination.ps1','ElysiumImageUpdateData.ps1','ElysiumImageUpdateUpload.ps1','ElysiumImageUpdateTasks.ps1','ElysiumImageNativeDdns.ps1','ElysiumImageDdnsProviders.ps1','ElysiumImageMultiWanStartup.ps1','ElysiumImageConfigurationBackup.ps1','ElysiumImageConfigurationRestore.ps1','ElysiumImageConfigurationBackupApi.ps1','ElysiumImageStorageFiles.ps1','ElysiumImageStorageDownload.ps1','ElysiumImageStorageUpload.ps1','ElysiumImageStorageDirectories.ps1','ElysiumImageStorageMove.ps1','ElysiumImageStorageRecycle.ps1','ElysiumImageLargeFiles.ps1','ElysiumImageStorageRemoval.ps1','ElysiumImageStoragePage.ps1','ElysiumImageUploadSpace.ps1','ElysiumImageStorageUsage.ps1','ElysiumImageStorageRange.ps1','ElysiumImageUploadReserve.ps1','ElysiumImageDataGrowth.ps1','ElysiumImageUpdateRemote.ps1','ElysiumImageSecureDefault.ps1','ElysiumImageHomeNetwork.ps1','ElysiumImageApplicationData.ps1','ElysiumImageContainerRuntime.ps1','ElysiumImageBootRecovery.ps1','ElysiumImageManagementRestart.ps1','ElysiumImageConfigurationRestoreApi.ps1','ElysiumImageConsoleRecovery.ps1','ElysiumImageBootDiagnostics.ps1','ElysiumImageContainerIsolation.ps1','ElysiumImageChatCompatibility.ps1','ElysiumImageStorageDisks.ps1','ElysiumImageStorageFilesystem.ps1','ElysiumImageStorageExternal.ps1','ElysiumImageStorageExternalDownload.ps1','ElysiumImageStorageImport.ps1','ElysiumImageContainerControl.ps1','ElysiumImageContainerDeployment.ps1')){
    $source=Join-Path $PSScriptRoot $name
    Copy-Item -LiteralPath $source -Destination (Join-Path $inputDirectory $name)
    $sourceHashes[$name]=Digest $source
}
function Port {
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try{$listener.Start();([Net.IPEndPoint]$listener.LocalEndpoint).Port}finally{$listener.Stop()}
}
$sshPort=Port
$httpPort=Port
$linkPort=Port
$clientPort=Port
$qmpPort=Port
$serialPort=if($ValidateConsoleSafeBoot){Port}else{0}
$upstreamPort=Port
$wanLinkPort=Port
$backupWanLinkPort=if($ValidateMultiWanStartup){Port}else{0}
$connection=@('-o','BatchMode=yes','-o','StrictHostKeyChecking=no','-o',"UserKnownHostsFile=$case/known-hosts",'-o','LogLevel=ERROR','-o','ConnectTimeout=2','-o','ServerAliveInterval=5','-o','ServerAliveCountMax=3')
if($FixtureSshKey){$connection+=@('-i',(Resolve-Path -LiteralPath $FixtureSshKey).ProviderPath,'-o','IdentitiesOnly=yes')}
$sshArgs=$connection+@('-p',[string]$sshPort,'root@127.0.0.1')
$clientArgs=$connection+@('-p',[string]$clientPort,'root@127.0.0.1')
$upstreamArgs=$connection+@('-p',[string]$upstreamPort,'root@127.0.0.1')
function Guest([string]$Command){$Command=$Command.Replace(([string][char]13+[char]10),[string][char]10);$out=(& ssh @sshArgs $Command 2>&1|Out-String).Trim();if($LASTEXITCODE){throw "Router command failed: $out"};$out}
function Client([string]$Command){$Command=$Command.Replace(([string][char]13+[char]10),[string][char]10);$out=(& ssh @clientArgs $Command 2>&1|Out-String).Trim();if($LASTEXITCODE){throw "Client command failed: $out"};$out}
function Boot([string]$Previous=''){
    $end=(Get-Date).AddSeconds(150)
    do{
        $boot=(& ssh @sshArgs 'cat /proc/sys/kernel/random/boot_id' 2>$null|Out-String).Trim()
        if(!$LASTEXITCODE -and $boot -match '^[0-9a-f-]{36}$' -and $boot -cne $Previous){return $boot}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    throw 'Image did not expose its LAN management address.'
}
function Http([string]$Path,[string]$Method='GET',[string]$Body=''){
    $params=@{Uri="http://127.0.0.1:$httpPort$Path";Method=$Method;TimeoutSec=10;SkipHttpErrorCheck=$true;Headers=@{Origin="http://127.0.0.1:$httpPort"}}
    if($Method -ne 'GET'){$params.ContentType='application/json';$params.Body=$Body}
    Invoke-WebRequest @params
}
function BrowserResult([string]$Name){
    if(!$WaitForBrowser){return @{status='NOT_RUN'}}
    $marker=Join-Path $case $Name
    $end=(Get-Date).AddMinutes(3)
    while(!(Test-Path -LiteralPath $marker)){
        if((Get-Date) -gt $end){throw 'Browser inspection marker was not received.'}
        Start-Sleep -Seconds 1
    }
    Get-Content -LiteralPath $marker -Raw|ConvertFrom-Json
}
function StartVm([string[]]$VmArguments,[string]$Name){
    $quoted=$VmArguments|ForEach-Object{if($_ -match '\s'){'"'+$_+'"'}else{$_}}
    Start-Process -FilePath $runtime.Qemu -ArgumentList ($quoted -join ' ') -RedirectStandardError "$case/$Name-error.log" -WindowStyle Hidden -PassThru
}
function ManagementLink([bool]$Up,[string]$Name='management'){
    $tcp=[Net.Sockets.TcpClient]::new('127.0.0.1',$qmpPort)
    try{
        $stream=$tcp.GetStream();$stream.ReadTimeout=5000
        $reader=[IO.StreamReader]::new($stream)
        $writer=[IO.StreamWriter]::new($stream);$writer.AutoFlush=$true
        $null=$reader.ReadLine()
        foreach($request in @(@{execute='qmp_capabilities';id='cap'},@{execute='set_link';arguments=@{name=$Name;up=$Up};id='link'})){
            $writer.WriteLine(($request|ConvertTo-Json -Compress -Depth 4))
            do{$reply=$reader.ReadLine()|ConvertFrom-Json}while($reply.id -cne $request.id)
            if($reply.error){throw ($reply.error|ConvertTo-Json -Compress)}
        }
    }finally{$tcp.Dispose()}
}
function WiredHealth([bool]$RequireOutage=$false){
    $down=!$RequireOutage
    $end=(Get-Date).AddSeconds(90)
    do{
        try{
            $health=Client 'wget -T 2 -q -O - http://10.0.11.11/healthz'
            if($down -and $health -match '"status":"ok"'){
                if($RequireOutage -and ($ValidateUpdateStatus -or $ValidateSecureDefault -or $ValidateHomeNetwork)){
                    # An old lease plus HTTP readiness can precede dnsmasq's final
                    # DHCP probe. Keep the management backend isolated until a
                    # new wired lease proves the actual DHCP server has started.
                    $null=Client 'ubus call network.interface.wan down; ubus call network.interface.wan up'
                    $leaseEnd=(Get-Date).AddSeconds(40)
                    do{
                        $lease=Client 'ubus call network.interface.wan status'|ConvertFrom-Json
                        if($lease.up -and $lease.data.dhcpserver -ceq '10.0.11.11'){return $health}
                        Start-Sleep -Milliseconds 500
                    }while((Get-Date) -lt $leaseEnd)
                    throw 'Wired DHCP did not restart before reconnecting lab management.'
                }
                return $health
            }
        }catch{$down=$true}
        Start-Sleep -Milliseconds 500
    }while((Get-Date) -lt $end)
    throw 'Wired client did not observe the expected management service readiness.'
}
$facts=[ordered]@{status='RUNNING';phase='boot-image';imageSha256=$manifest.image.sha256;manifestSha256=(Digest $manifestPath);baseBefore=$baseHash;sourceSha256=$sourceHashes;validateGateway=[bool]$ValidateGateway;validateSingleWan=[bool]$ValidateSingleWan;validatePppoe=[bool]$ValidatePppoe;validatePppoeAfterUpdate=[bool]$ValidatePppoeAfterUpdate;validatePppoePreservingUpdate=[bool]$ValidatePppoePreservingUpdate;pppoeReconnectSamples=$PppoeSamples}
$router=$null
$client=$null
$upstream=$null
. (Join-Path $PSScriptRoot 'ElysiumImageGateway.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageSingleWan.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImagePppoe.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImagePppoeFaults.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageAb.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdate.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdateStatus.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdateCoordination.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdateData.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdateUpload.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdateTasks.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageNativeDdns.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageDdnsProviders.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageMultiWanStartup.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageConfigurationBackup.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageConfigurationRestore.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageConfigurationBackupApi.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageFiles.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageDownload.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageUpload.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageDirectories.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageMove.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageRecycle.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageLargeFiles.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageRemoval.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStoragePage.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUploadSpace.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageUsage.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageRange.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUploadReserve.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageDataGrowth.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageUpdateRemote.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageSecureDefault.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageHomeNetwork.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageApplicationData.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageContainerRuntime.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageContainerControl.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageContainerDeployment.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageBootRecovery.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageManagementRestart.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageConfigurationRestoreApi.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageConsoleRecovery.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageBootDiagnostics.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageContainerIsolation.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageChatCompatibility.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageDisks.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageFilesystem.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageExternal.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageExternalDownload.ps1')
. (Join-Path $PSScriptRoot 'ElysiumImageStorageImport.ps1')
try{
    $common=@('-machine','q35','-m','2048','-smp','2','-drive',"if=pflash,format=raw,readonly=on,file=$($runtime.Firmware)",'-display','none','-monitor','none')
    # SHA instructions shorten large update-payload checks in software emulation.
    # PPPoE latency comparisons keep their existing CPU model.
    if($ValidateUpdate -or $ValidateUpdateStatus -or $ValidateSecureDefault -or $ValidateHomeNetwork -or $ValidateConfigurationRestore){$common+=@('-cpu','max');$facts.updateCpuModel='max'}
    $wanBackend='user,id=wan,restrict=on,net=10.70.1.0/24,host=10.70.1.2'
    if($ValidateGateway){
        $facts.phase='prepare-upstream'
        $upstreamMemory=if($ValidateRemoteUpdate){'1536'}else{'512'}
        $upstreamArgsVm=$common+@('-name','Elysium-Image-WAN-Fixture','-m',$upstreamMemory,'-drive',"file=$base,format=raw,if=virtio,snapshot=on",'-serial',"file:$case/upstream-serial.log",
            '-netdev',"user,id=manage,restrict=on,net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:$upstreamPort-192.168.1.1:22",'-device','virtio-net-pci,netdev=manage,mac=52:54:00:73:00:01',
            '-netdev',"socket,id=wire,listen=127.0.0.1:$wanLinkPort",'-device','virtio-net-pci,netdev=wire,mac=52:54:00:73:00:02')
        if($ValidateMultiWanStartup){$upstreamArgsVm+=@('-netdev',"socket,id=wire2,listen=127.0.0.1:$backupWanLinkPort",'-device','virtio-net-pci,netdev=wire2,mac=52:54:00:73:00:03')}
        $upstream=StartVm $upstreamArgsVm 'upstream'
        $facts.upstream=Initialize-ImageUpstream
        if($ValidateMultiWanStartup){$facts.secondUpstream=Initialize-ImageSecondWan}
        $wanBackend="socket,id=wan,connect=127.0.0.1:$wanLinkPort"
    }
    $routerSerial=if($ValidateConsoleSafeBoot){@('-chardev',"socket,id=elysium-serial,host=127.0.0.1,port=$serialPort,server=on,wait=off,logfile=$case/router-serial.log",'-serial','chardev:elysium-serial')}else{@('-serial',"file:$case/router-serial.log")}
    $vmArgs=$common+@('-name','Elysium-Image-First-Boot','-qmp',"tcp:127.0.0.1:$qmpPort,server=on,wait=off",'-drive',"file=$image,format=raw,if=virtio,snapshot=on",
        '-netdev',$wanBackend,'-device','virtio-net-pci,id=wan-adapter,netdev=wan,mac=52:54:00:71:00:01',
        '-netdev',"user,id=lan,restrict=on,net=10.0.11.0/24,host=10.0.11.2,hostfwd=tcp:127.0.0.1:$sshPort-10.0.11.11:22,hostfwd=tcp:127.0.0.1:$httpPort-10.0.11.11:80",'-device','virtio-net-pci,id=management,netdev=lan,mac=52:54:00:71:00:02',
        '-netdev',"socket,id=client,listen=127.0.0.1:$linkPort",'-device','virtio-net-pci,netdev=client,mac=52:54:00:71:00:03')
    $vmArgs+=$routerSerial
    if($ValidateMultiWanStartup){$vmArgs+=@('-netdev',"socket,id=wanbackup,connect=127.0.0.1:$backupWanLinkPort",'-device','virtio-net-pci,id=wan-backup-adapter,netdev=wanbackup,mac=52:54:00:71:00:04')}
    if($ValidateStorageDisks){
        $spare=New-ImageStorageDiskFixture
        $vmArgs+=@('-drive',"file=$spare,format=raw,if=virtio,readonly=on")
    }
    if($ValidateStorageFilesystem){
        $spare=New-ImageStorageFilesystemFixture
        $vmArgs+=@('-drive',"file=$spare,format=raw,if=virtio,readonly=on")
    }
    $router=StartVm $vmArgs 'router'
    # Keep the management backend's DHCP server disconnected during first boot.
    $isolated=$false
    for($attempt=0;$attempt -lt 30;$attempt++){
        try{ManagementLink $false;if($ValidateOfflineFirstBoot){ManagementLink $false 'wan-adapter'};if($ValidateMultiWanStartup){ManagementLink $false 'wan-backup-adapter'};$isolated=$true;break}catch{Start-Sleep -Milliseconds 100}
    }
    if(!$isolated){throw 'Could not isolate lab management DHCP before boot.'}
    $facts.labManagementLinkIsolated=$true
    if($ValidateOfflineFirstBoot){$facts.wanDisconnectedBeforeWiredSetup=$true}
    if($ValidateConsoleSafeBoot){
        $facts.consoleSafeBoot=[ordered]@{status='RUNNING';firstSelection=(Select-ImageConsoleSafeBoot $serialPort)}
    }
    $facts.phase='wired-dhcp-client'
    $client=StartVm ($common+@('-name','Elysium-Image-Wired-Client','-m','512','-drive',"file=$base,format=raw,if=virtio,snapshot=on",'-serial',"file:$case/client-serial.log",
        '-netdev',"user,id=manage,restrict=on,net=192.168.1.0/24,host=192.168.1.2,hostfwd=tcp:127.0.0.1:$clientPort-192.168.1.1:22",'-device','virtio-net-pci,netdev=manage,mac=52:54:00:72:00:01',
        '-netdev',"socket,id=wire,connect=127.0.0.1:$linkPort",'-device','virtio-net-pci,netdev=wire,mac=52:54:00:72:00:02')) 'client'
    $clientReady=$false
    for($attempt=0;$attempt -lt 90;$attempt++){
        & ssh @clientArgs 'true' 2>$null|Out-Null
        if(!$LASTEXITCODE){$clientReady=$true;break}
        Start-Sleep -Milliseconds 500
    }
    if(!$clientReady){throw 'Wired test client did not boot.'}
    $facts.wiredHealth=WiredHealth
    $facts.clientDhcp=Client 'ubus call network.interface.wan status'
    if($facts.clientDhcp -notmatch '"dhcpserver": "10\.0\.11\.11"'){throw 'DHCP offer did not come from Elysium.'}
    ManagementLink $true
    if($ValidateSecureDefault){Test-ImageSecureDefault;$facts.status='PASS';$facts.phase='complete';return}
    $facts.bootBefore=Boot
    if($FixtureSshKey){
        $denial=(& ssh @sshArgs -o PreferredAuthentications=none -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no 'true' 2>&1|Out-String).Trim()
        $denied=$LASTEXITCODE
        if($denied -eq 0 -or $denial -notmatch 'Permission denied'){throw 'Key-only image did not refuse unauthenticated SSH.'}
        $facts.sshAccess=@{mode='keyOnly';keyAuthenticated=$true;anonymousExitCode=$denied;anonymousResult=$denial;policy=(Guest 'cat /etc/elysium/access-policy.json; cat /etc/config/dropbear')}
        $facts.sshAccessBefore=Guest 'sha256sum /etc/elysium/access-policy.json /etc/config/dropbear /etc/dropbear/authorized_keys'
    }
    $facts.phase='first-boot-management'
    $facts.initial=Guest @'
set -eu
test "$(uci -q get network.wan.device)" = eth0
test "$(uci -q get network.lan.ipaddr)" = 10.0.11.11
test ! -e /etc/uci-defaults/90-elysium-first-boot
test ! -e /etc/elysium/auth/admin.json
test -e /etc/rc.d/S09elysium-package-rpcd
test -e /etc/rc.d/S80elysiumd
cat /etc/elysium/image.json
version=$(jsonfilter -i /etc/elysium/image.json -e '@.package.version')
apk info -e "elysiumd=$version" >/dev/null
ubus call network.interface.wan status
ubus call service list '{"name":"elysium-rpcd","verbose":true}'
sha256sum /etc/config/network /etc/config/dhcp /etc/elysium/network-role-state.d/role-plan-*.json
'@
    $expectedBridge=if($ValidateMultiWanStartup){'eth1 eth2 eth3'}else{'eth1 eth2'}
    if((Guest 'uci -q get network.lan_device.ports') -cne $expectedBridge){throw 'Factory LAN port membership differs.'}
    $facts.phase='wait-api'
    $ready=$false
    for($attempt=0;$attempt -lt 40;$attempt++){
        try{$health=Http '/healthz';if($health.StatusCode -eq 200){$ready=$true;break}}catch{}
        Start-Sleep -Milliseconds 250
    }
    if(!$ready){throw 'Native console HTTP service failed to start.'}
    $facts.health=$health.Content|ConvertFrom-Json
    $page=Http '/'
    if($page.StatusCode -ne 200 -or $page.Headers.'Content-Type' -notmatch 'text/html' -or $page.Content -notmatch 'assets/index-'){throw 'Built console was not served.'}
    $script=[regex]::Match($page.Content,'src="(\./assets/[^" ]+\.js)"').Groups[1].Value
    if(!$script){throw 'Console entry script missing.'}
    $asset=Http ('/'+$script.Substring(2))
    if($asset.StatusCode -ne 200 -or $asset.Headers.'Content-Type' -notmatch 'text/javascript'){throw 'Console JavaScript MIME differs.'}
    $facts.consoleEntry=$script
    $facts.consoleBytes=$asset.RawContentLength
    $setup=Http '/api/v1/auth/setup'
    if(!($setup.Content|ConvertFrom-Json).setupRequired){throw 'Fresh image already contains credentials.'}
    $protected=Http '/api/v1/system/status'
    if($protected.StatusCode -ne 401){throw 'System API did not require login.'}
    $short=Http '/api/v1/auth/setup' 'POST' '{"password":"abcde","confirmation":"abcde"}'
    if($short.StatusCode -ne 400){throw 'Five-character password was accepted.'}
    $facts.phase='browser-ready'
    @{case=$case;url="http://127.0.0.1:$httpPort";sshPort=$sshPort;stage='setup'}|ConvertTo-Json|Set-Content -LiteralPath "$case/browser-ready.json" -Encoding utf8NoBOM
    $facts.browserInitial=BrowserResult 'browser-initial.json'
    $created=Http '/api/v1/auth/setup' 'POST' '{"password":"abc123","confirmation":"abc123"}'
    if($created.StatusCode -ne 201){throw 'Six-character password setup failed.'}
    @{stage='login';username='Elysium'}|ConvertTo-Json|Set-Content -LiteralPath "$case/browser-login-ready.json" -Encoding utf8NoBOM
    $facts.browserLogin=BrowserResult 'browser-login.json'
    $facts.dhcpLease=Guest 'cat /tmp/dhcp.leases'
    if($facts.dhcpLease -notmatch '52:54:00:72:00:02 10\.0\.11\.'){throw 'No wired-client DHCP lease.'}
    if($ValidateUpdateData){$facts.dataFirstBoot=Test-ImageDataMount}
    if($ValidateDataGrowth -or $ValidateHomeNetwork){Test-ImageDataGrowth 'first-boot' -First}
    if($ValidateApplicationData){Test-ImageApplicationData 'first-boot' -First}
    if($ValidateContainerRuntime){Test-ImageContainerRuntime 'first-boot' -First}
    if($ValidateGateway){
        if($ValidateSingleWan){
            $facts.phase='single-wan-settings'
            $facts.singleWan=Test-SingleWanSettings
        }
        $facts.phase='gateway-before-restart'
        $facts.gatewayBefore=Test-ImageGateway 'first-boot'
        $facts.phase='wan-cable-reconnect'
        $facts.wanReconnect=Test-ImageWanReconnect
        if($ValidatePppoePreservingUpdate){$facts.legacyPppoe=Initialize-LegacyPppoeConfiguration}
        if($ValidatePppoe -and !$ValidatePppoeAfterUpdate){
            $facts.phase='pppoe-protocol'
            $facts.pppoe=Test-ImagePppoe
            if($ValidatePppoeFaults){
                $facts.phase='pppoe-failure-paths'
                $facts.pppoeFaults=Test-ImagePppoeFaults
            }
        }
        if($ValidateBrowserPppoe){
            $facts.phase='browser-pppoe'
            $facts.browserPppoe=Test-ImageBrowserPppoe
        }
    }
    if($ValidateBootDiagnostics){$facts.phase='boot-diagnostics';Test-ImageBootDiagnostics}
    if($ValidateContainerIsolation){$facts.phase='container-isolation';Test-ImageContainerIsolation}
    if($ValidateChatCompatibility){
        Test-ImageChatCompatibility
        $facts.gatewayAfterChat=Test-ImageGateway 'after-chat-compatibility'
        $facts.phase='complete'
        $facts.status='PASS'
        return
    }
    $facts.phase='restart-image'
    $facts.beforeRestart=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/elysium/network-role-state.d/role-plan-*.json'
    $restartCommand=if($ValidatePppoe -or $ValidateBrowserPppoe){'sync && reboot'}else{'sync && reboot -f'}
    & ssh @sshArgs $restartCommand 2>$null|Out-Null
    ManagementLink $false
    $facts.wiredAfterRestart=WiredHealth $true
    ManagementLink $true
    $facts.bootAfter=Boot $facts.bootBefore
    $ready=$false
    for($attempt=0;$attempt -lt 40;$attempt++){
        try{if((Http '/healthz').StatusCode -eq 200){$ready=$true;break}}catch{}
        Start-Sleep -Milliseconds 250
    }
    if(!$ready){throw 'Native HTTP service did not return after reboot.'}
    $facts.afterRestart=Guest 'sha256sum /etc/elysium/auth/admin.json /etc/config/network /etc/config/dhcp /etc/elysium/network-role-state.d/role-plan-*.json'
    if($facts.beforeRestart -cne $facts.afterRestart){throw 'Credentials or network settings changed on reboot.'}
    $post=Http '/api/v1/auth/setup'
    if(($post.Content|ConvertFrom-Json).setupRequired){throw 'Login credentials did not survive reboot.'}
    $login=Http '/api/v1/auth/login' 'POST' '{"username":"Elysium","password":"abc123"}'
    if($login.StatusCode -ne 200 -or !($login.Content|ConvertFrom-Json).authenticated){throw 'Original login did not survive reboot.'}
    if($ValidateDataGrowth -or $ValidateHomeNetwork){Test-ImageDataGrowth 'after-source-restart'}
    if($ValidateApplicationData){Test-ImageApplicationData 'after-source-restart'}
    if($ValidateContainerRuntime){Test-ImageContainerRuntime 'after-source-restart'}
    if($ValidateGateway){
        $facts.phase='gateway-after-restart'
        $facts.gatewayAfter=if(($ValidatePppoe -and (!$ValidatePppoeAfterUpdate -or $ValidatePppoePreservingUpdate)) -or $ValidateBrowserPppoe){Test-ImagePppoeConnectivity 'after-system-reboot'}else{Test-ImageGateway 'after-system-reboot'}
    }
    if($ValidateAb){
        $facts.phase='ab-trial-and-fallback'
        $facts.abTrial=Test-ImageAbTrial $facts.bootAfter
    }
    if($ValidateUpdate){
        $facts.phase='signed-system-update'
        Test-ImageSystemUpdate $facts.bootAfter
    }
    if($ValidateConfigurationBackup){$facts.phase='configuration-backup';Test-ImageConfigurationBackup;$facts.bootAfter=$facts.configurationBackup.bootAfter}
    if($ValidateUpdateStatus){
        if($ValidateBootRecovery){
            $facts.legacyBootRecovery=[ordered]@{markerAbsent=(Guest 'test ! -e /usr/share/elysium/boot-mode-v1 && echo LEGACY_WITHOUT_BOOT_MODE');endpointStatus=[int](Http '/api/v1/system/boot').StatusCode}
            if($facts.legacyBootRecovery.endpointStatus -ne 404){throw 'Recovery delivery test did not begin on a legacy source.'}
        }
        $facts.phase='update-status-api'
        Test-ImageUpdateStatus $facts.bootAfter
    }
    if($ValidateBootRecovery){$facts.phase='boot-recovery';Test-ImageBootRecovery}
    if($ValidateStorageFiles){$facts.phase='storage-files';Test-ImageStorageFiles $facts.bootAfter}
    if($ValidateConfigurationRestore){$facts.phase='configuration-restore';Test-ImageConfigurationRestore $facts.bootAfter}
    if($ValidateDdnsProviders){$facts.phase='ddns-provider-runtime';Test-ImageDdnsProviders}
    if($ValidateMultiWanStartup){$facts.phase='multi-wan-startup';Test-ImageMultiWanStartup}
    if($ValidateConfigurationBackup){
        $facts.phase='configuration-backup-after-upgrade'
        $facts.configurationBackup.afterUpgrade=Guest '/usr/sbin/elysiumd --system-config-backup-list'
        $facts.configurationBackup.bytesAfterUpgrade=Guest 'sha256sum /mnt/elysium-data/configuration-backups/[0-9]*.json'
        if($facts.configurationBackup.afterUpgrade -cne $facts.configurationBackup.beforeReboot -or $facts.configurationBackup.bytesAfterUpgrade -cne $facts.configurationBackup.bytesBeforeReboot){throw 'Configuration recovery points changed across the signed upgrade.'}
    }
    if($ValidatePppoeAfterUpdate){Test-ImageUpgradedPppoe}
    if($ValidateHomeNetwork){Test-ImageHomeNetwork;$facts.phase='complete';$facts.status='PASS';return}
    if($FixtureSshKey){
        $facts.sshAccessAfter=Guest 'sha256sum /etc/elysium/access-policy.json /etc/config/dropbear /etc/dropbear/authorized_keys'
        $refusal=(& ssh @sshArgs -o PreferredAuthentications=none -o PubkeyAuthentication=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no 'true' 2>&1|Out-String).Trim()
        if($LASTEXITCODE -eq 0 -or $refusal -notmatch 'Permission denied' -or $facts.sshAccessAfter -cne $facts.sshAccessBefore){throw 'Upgraded image lost its key-only access policy.'}
        $facts.sshAccess.anonymousAfterUpgrade=$refusal
        $facts.sshAccess.configurationPreserved=$true
    }
    if($ValidatePppoe -and !$facts.pppoe.timeTargetPassed){
        $facts.phase='pppoe-latency-gate'
        throw 'Observed API-to-usable PPPoE sample exceeded the 4000ms lab target.'
    }
    $facts.phase='complete'
    $facts.status='PASS'
}catch{
    $facts.status='FAILED'
    $facts.error=($_|Out-String).Trim()
    try{
        ManagementLink $true
        $diagnostic=if($ValidatePppoe -or $ValidateBrowserPppoe){'ubus call network.interface.wan status; sha256sum /etc/config/network; cat /tmp/elysium-ppp-observer.error; true'}else{'logread; cat /etc/config/network; cat /etc/config/dhcp; cat /etc/config/elysiumd; ls -l /etc/uci-defaults; true'}
        if($ValidateUpdate){$diagnostic='cat /tmp/update-interrupted.log; cat /etc/elysium/update/prepared.json; cat /etc/elysium/update/pending.json; cat /proc/cmdline; cat /proc/self/mountinfo; logread; true'}
        if($ValidateConfigurationRestore){$diagnostic='cat /etc/elysium/update/prepared.json; cat /etc/elysium/update/pending.json; cat /proc/cmdline; ubus call network.interface.wan status; logread; true'}
        $facts.diagnostics=Guest $diagnostic
    }catch{}
    if($ValidateGateway){try{$facts.upstreamDiagnostics=Upstream 'ip addr; ip route; cat /tmp/elysium-gateway-http.log; true'}catch{}}
    if($ValidateContainerRuntime){try{$facts.containerDiagnostics=Guest 'docker info; cat /tmp/elysium-containers/daemon.json; cat /etc/elysium/containers.json; ubus call service list; true'}catch{}}
    if($ValidateRemoteUpdate){try{$facts.remoteDiagnostics=Upstream 'cat /tmp/elysium-update-https.log; df -k /tmp; true'}catch{}}
    if($ValidateUpdate){try{$facts.updateClientDiagnostics=Client 'ubus call network.interface.wan status; ip route; logread | tail -n 80; true'}catch{}}
}finally{
    foreach($vm in @($client,$router,$upstream)){if($vm -and !$vm.HasExited){$vm.Kill();$vm.WaitForExit()}}
    if($ValidateStorageDisks -and $facts.storageDisks.path){
        $facts.storageDisks.spareAfter=Digest $facts.storageDisks.path
        if($facts.storageDisks.spareAfter -cne $facts.storageDisks.spareBefore){
            $facts.status='FAILED'
            $facts.error='The read-only spare disk changed.'
        }
    }
    if($ValidateStorageFilesystem -and $facts.storageFilesystem.path){
        $facts.storageFilesystem.spareAfter=Digest $facts.storageFilesystem.path
        if($facts.storageFilesystem.spareAfter -cne $facts.storageFilesystem.spareBefore){
            $facts.status='FAILED'
            $facts.error='The external filesystem sample changed.'
        }
    }
    $facts.imageAfter=Digest $image
    $facts.baseAfter=Digest $base
    if($facts.imageAfter -cne $manifest.image.sha256 -or $facts.baseAfter -cne $baseHash){$facts.status='FAILED';$facts.error='Input image changed.'}
    $facts|ConvertTo-Json -Depth 28|Set-Content -LiteralPath "$case/result.json" -Encoding utf8NoBOM
    Write-Output $case
    if(($ValidateSecureDefault -or $ValidateHomeNetwork -or $ValidateChatCompatibility) -and $facts.status -cne 'PASS'){throw $facts.error}
}
if($facts.status -cne 'PASS'){throw $facts.error}
exit 0
