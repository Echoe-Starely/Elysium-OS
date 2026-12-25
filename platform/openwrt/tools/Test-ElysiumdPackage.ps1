[CmdletBinding()]
param(
  [string]$ArtifactPath,
  [string]$OutputDirectory,
  [string]$ChatBuildDirectory,
  [switch]$CheckChatInputs
)

$ErrorActionPreference = 'Stop'
$projectRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\..'))
$packageDirectory = Join-Path $projectRoot 'platform\openwrt\package\elysiumd'
if (-not $ArtifactPath) {
  $ArtifactPath = Join-Path $projectRoot '.tmp\openwrt-artifacts\x86_64\elysiumd'
}

$resolvedArtifactPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ArtifactPath)
$checksumPath = Join-Path (Split-Path -Parent $resolvedArtifactPath) 'elysiumd.sha256'
$networkArtifactPath = Join-Path (Split-Path -Parent $resolvedArtifactPath) 'elysium-networkd'
$networkChecksumPath = Join-Path (Split-Path -Parent $resolvedArtifactPath) 'elysium-networkd.sha256'
$makefilePath = Join-Path $packageDirectory 'Makefile'
$configPath = Join-Path $packageDirectory 'files\elysiumd.config'
$initPath = Join-Path $packageDirectory 'files\elysiumd.init'
$networkInitPath = Join-Path $packageDirectory 'files\elysium-networkd.init'
$recoveryInitPath = Join-Path $packageDirectory 'files\elysium-network-recovery.init'
$managedRpcdInitPath = Join-Path $packageDirectory 'files\elysium-package-rpcd.init'
$passwordSetupPath = Join-Path $packageDirectory 'files\elysium-set-admin-password'
$nativeApplicationPath = Join-Path $packageDirectory 'files\elysium-system.application.json'

$chatFiles = @(
  @{ input = 'elysium-chat.application.json'; path = '/usr/share/elysium/applications/elysium.chat.json'; mode = '0644' }
  @{ input = 'elysium-chat.init'; path = '/etc/init.d/elysium-chat'; mode = '0755' }
  @{ input = 'elysium-chat-prepare.init'; path = '/etc/init.d/elysium-chat-prepare'; mode = '0755' }
  @{ input = 'elysium-qq-service'; path = '/usr/sbin/elysium-qq-service'; mode = '0755' }
  @{ input = 'chat_behavior.py'; path = '/usr/lib/elysium-chat/chat_behavior.py'; mode = '0644' }
  @{ input = 'chat_browser.py'; path = '/usr/lib/elysium-chat/chat_browser.py'; mode = '0644' }
  @{ input = 'chat_browser_login.py'; path = '/usr/lib/elysium-chat/chat_browser_login.py'; mode = '0644' }
  @{ input = 'chat_browser_network.py'; path = '/usr/lib/elysium-chat/chat_browser_network.py'; mode = '0644' }
  @{ input = 'chat_browser_payload.py'; path = '/usr/lib/elysium-chat/chat_browser_payload.py'; mode = '0644' }
  @{ input = 'chat_browser_sidecar.py'; path = '/usr/lib/elysium-chat/chat_browser_sidecar.py'; mode = '0644' }
  @{ input = 'chat_library.py'; path = '/usr/lib/elysium-chat/chat_library.py'; mode = '0644' }
  @{ input = 'chat_media.py'; path = '/usr/lib/elysium-chat/chat_media.py'; mode = '0644' }
  @{ input = 'chat_social.py'; path = '/usr/lib/elysium-chat/chat_social.py'; mode = '0644' }
  @{ input = 'chat_social_bridge.py'; path = '/usr/lib/elysium-chat/chat_social_bridge.py'; mode = '0644' }
  @{ input = 'chat_social_browser.py'; path = '/usr/lib/elysium-chat/chat_social_browser.py'; mode = '0644' }
  @{ input = 'chat_social_model.py'; path = '/usr/lib/elysium-chat/chat_social_model.py'; mode = '0644' }
  @{ input = 'chat_social_qq.py'; path = '/usr/lib/elysium-chat/chat_social_qq.py'; mode = '0644' }
  @{ input = 'chat_social_runtime.py'; path = '/usr/lib/elysium-chat/chat_social_runtime.py'; mode = '0644' }
  @{ input = 'chat_social_service.py'; path = '/usr/lib/elysium-chat/chat_social_service.py'; mode = '0644' }
  @{ input = 'chat_turn_tools.py'; path = '/usr/lib/elysium-chat/chat_turn_tools.py'; mode = '0644' }
  @{ input = 'chat_web.py'; path = '/usr/lib/elysium-chat/chat_web.py'; mode = '0644' }
  @{ input = 'chat_social_page.js'; path = '/usr/lib/elysium-chat/chat_social_page.js'; mode = '0644' }
  @{ input = 'chat_social_publish.js'; path = '/usr/lib/elysium-chat/chat_social_publish.js'; mode = '0644' }
  @{ input = 'worker.py'; path = '/usr/lib/elysium-chat/worker.py'; mode = '0644' }
  @{ input = 'qq-native.py'; path = '/usr/lib/elysium-chat/qq-native.py'; mode = '0644' }
  @{ input = 'qq-native-install'; path = '/usr/lib/elysium-chat/native-install'; mode = '0755' }
  @{ input = 'elysium-chat-browser-runner'; path = '/usr/lib/elysium-chat/browser-runner'; mode = '0755' }
  @{ input = 'chat-component.json'; path = '/usr/lib/elysium-chat/component.json'; mode = '0644' }
  @{ input = 'chat-browser-component.json'; path = '/usr/lib/elysium-chat/browser-component.json'; mode = '0644' }
  @{ input = 'chat-seccomp.LICENSE.txt'; path = '/usr/lib/elysium-chat/seccomp.LICENSE.txt'; mode = '0644' }
  @{ input = '../../../../../packages/contracts/src/qq-faces.json'; path = '/usr/lib/elysium-chat/qq-faces.json'; mode = '0644'; makeSource = '"$(ELYSIUM_OS_ROOT)/packages/contracts/src/qq-faces.json"' }
  @{ input = '../../../tools/patch-chat-login.py'; path = '/usr/lib/elysium-chat/patch-login.py'; mode = '0644'; makeSource = '"$(ELYSIUM_OS_ROOT)/platform/openwrt/tools/patch-chat-login.py"' }
)
if ($ChatBuildDirectory -or $CheckChatInputs) {
  $recipe = Get-Content -LiteralPath $makefilePath -Raw
  foreach ($file in $chatFiles) {
    $source = if ($file.makeSource) { $file.makeSource } else { './files/' + $file.input }
    $install = if ($file.mode -eq '0755') { 'INSTALL_BIN' } else { 'INSTALL_DATA' }
    $fragment = '$(' + $install + ') ' + $source + ' $(1)' + $file.path
    if (-not $recipe.Contains($fragment) -or
        -not (Test-Path -LiteralPath (Join-Path $packageDirectory ('files/' + $file.input)) -PathType Leaf)) {
      throw "Missing native Chat package input for $($file.path)"
    }
  }
  $app = Get-Content -LiteralPath (Join-Path $packageDirectory 'files/elysium-chat.application.json') -Raw | ConvertFrom-Json
  if ('elysium-chat' -notin $app.services -or 'system.update.write' -notin $app.requestedCapabilities) {
    throw 'Invalid native Chat application declaration.'
  }
  foreach ($required in @('$(call Compile/ElysiumChat)', '$(call Install/ElysiumChat,$(1))',
      '$(INSTALL_BIN) $(PKG_BUILD_DIR)/native-jail $(1)/usr/lib/elysium-chat/native-jail',
      '$(INSTALL_DATA) $(PKG_BUILD_DIR)/chat-browser-seeds/browser-engine.gz $(1)/usr/lib/elysium-chat/browser-engine.gz',
      '$(INSTALL_DATA) $(PKG_BUILD_DIR)/chat-browser-seeds/browser-worker.gz $(1)/usr/lib/elysium-chat/browser-worker.gz')) {
    if (-not $recipe.Contains($required)) { throw "Missing native Chat build input: $required" }
  }
  if ($CheckChatInputs) {
    return [pscustomobject]@{ ChatSourceInputs = $chatFiles.Count; DeviceChanged = $false }
  }
  & python (Join-Path $PSScriptRoot 'elysium_chat_component.py') --verify-build $ChatBuildDirectory
  if ($LASTEXITCODE -ne 0) { throw 'Unverified native Chat build outputs.' }
}

foreach ($requiredPath in @($resolvedArtifactPath, $checksumPath, $networkArtifactPath, $networkChecksumPath, $makefilePath, $configPath, $initPath, $networkInitPath, $recoveryInitPath, $managedRpcdInitPath, $passwordSetupPath, $nativeApplicationPath)) {
  if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
    throw "Required package input not found: $requiredPath"
  }
}
$networkExpectedHash = ((Get-Content -LiteralPath $networkChecksumPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
$networkActualHash = (Get-FileHash -LiteralPath $networkArtifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($networkExpectedHash -ne $networkActualHash) {
  throw "Network control candidate checksum mismatch: expected $networkExpectedHash, received $networkActualHash"
}

$expectedHash = ((Get-Content -LiteralPath $checksumPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
$actualHash = (Get-FileHash -LiteralPath $resolvedArtifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($expectedHash -ne $actualHash) {
  throw "Candidate checksum mismatch: expected $expectedHash, received $actualHash"
}

$bytes = [IO.File]::ReadAllBytes($resolvedArtifactPath)
if ($bytes.Length -lt 64 -or
    $bytes[0] -ne 0x7F -or $bytes[1] -ne 0x45 -or $bytes[2] -ne 0x4C -or $bytes[3] -ne 0x46 -or
    $bytes[4] -ne 2 -or $bytes[5] -ne 1 -or [BitConverter]::ToUInt16($bytes, 18) -ne 62) {
  throw 'Candidate is not a little-endian x86-64 ELF64 binary.'
}

$makefile = Get-Content -LiteralPath $makefilePath -Raw
$config = Get-Content -LiteralPath $configPath -Raw
$init = Get-Content -LiteralPath $initPath -Raw
$networkInit = Get-Content -LiteralPath $networkInitPath -Raw
$recoveryInit = Get-Content -LiteralPath $recoveryInitPath -Raw
$managedRpcdInit = Get-Content -LiteralPath $managedRpcdInitPath -Raw
$passwordSetup = Get-Content -LiteralPath $passwordSetupPath -Raw

$requiredMakefileFragments = @(
  'DEPENDS:=@TARGET_x86_64 +procd +mwan3',
  '$(INSTALL_DIR) $(1)/etc/elysium/package-transactions',
  'chmod 0700 $(1)/etc/elysium/package-transactions',
  '$(INSTALL_DIR) $(1)/etc/elysium/service-release',
  '$(INSTALL_DATA) ./files/elysium-system.application.json $(1)/usr/share/elysium/applications/elysium.system.json',
  'chmod 0700 $(1)/etc/elysium/service-release',
  'sha256sum -c',
  '$(INSTALL_BIN) $(PKG_BUILD_DIR)/elysiumd $(1)/usr/sbin/elysiumd',
  '$(INSTALL_BIN) $(PKG_BUILD_DIR)/elysium-networkd $(1)/usr/sbin/elysium-networkd',
  '$(INSTALL_BIN) ./files/elysium-set-admin-password $(1)/usr/sbin/elysium-set-admin-password',
  '$(INSTALL_CONF) ./files/elysiumd.config $(1)/etc/config/elysiumd',
  '$(INSTALL_BIN) ./files/elysiumd.init $(1)/etc/init.d/elysiumd',
  '$(INSTALL_BIN) ./files/elysium-networkd.init $(1)/etc/init.d/elysium-networkd',
  '$(INSTALL_BIN) ./files/elysium-network-recovery.init $(1)/etc/init.d/elysium-network-recovery',
  '$(INSTALL_BIN) ./files/elysium-package-rpcd.init $(1)/etc/init.d/elysium-package-rpcd'
)
foreach ($fragment in $requiredMakefileFragments) {
  if (-not $makefile.Contains($fragment)) {
    throw "Package Makefile is missing required fragment: $fragment"
  }
}

foreach ($fragment in @(
  '[ -t 0 ]',
  'stty -echo',
  '/usr/sbin/elysiumd --create-admin-credential',
  "set elysiumd.main.authentication_enabled='1'",
  '/etc/init.d/elysiumd restart'
)) {
  if (-not $passwordSetup.Contains($fragment)) {
    throw "administrator password setup is missing required fragment: $fragment"
  }
}
if ($config -notmatch "option\s+enabled\s+'0'") {
  throw 'elysiumd must remain disabled in the default UCI configuration.'
}
if ($config -notmatch "option\s+package_recovery_enabled\s+'0'") {
  throw 'Package startup recovery must remain disabled by default.'
}
if ($config -notmatch "option\s+package_workload_recovery_enabled\s+'0'") {
  throw 'Kernel workload startup recovery must remain disabled by default.'
}
if ($config -notmatch "option\s+package_managed_rpcd_enabled\s+'0'") {
  throw 'Managed rpcd must remain disabled by default.'
}
if ($config -notmatch "option\s+package_rpcd_upgrade_enabled\s+'0'") {
  throw 'Native rpcd HTTP submission must remain disabled by default.'
}
if ($config -notmatch "option\s+network_control_enabled\s+'0'") {
  throw 'elysium-networkd must remain disabled in the default UCI configuration.'
}
if ($config -notmatch "option\s+network_gateway_enabled\s+'0'") {
  throw 'elysiumd network gateway must remain disabled in the default UCI configuration.'
}
if ($config -notmatch "option\s+authentication_enabled\s+'0'" -or
    $config -notmatch "option\s+secure_cookie\s+'0'") {
  throw 'elysiumd authentication and secure-cookie switches must remain disabled by default.'
}

foreach ($fragment in @('START=75', 'USE_PROCD=1', 'config_get_bool enabled main network_control_enabled 0', 'procd_set_param command "$PROG"')) {
  if (-not $networkInit.Contains($fragment)) { throw "network control service is missing required fragment: $fragment" }
}
foreach ($fragment in @('START=15', '"$PROG" --recover')) {
  if (-not $recoveryInit.Contains($fragment)) { throw "network recovery service is missing required fragment: $fragment" }
}
foreach ($fragment in @('START=09', 'config_get_bool enabled main package_managed_rpcd_enabled 0', '"$PROG" --package-managed-rpcd-start', '"$PROG" --package-managed-rpcd-stop')) {
  if (-not $managedRpcdInit.Contains($fragment)) { throw "Managed rpcd service is missing required fragment: $fragment" }
}

$requiredInitFragments = @(
  '#!/bin/sh /etc/rc.common',
  'USE_PROCD=1',
  'config_get_bool enabled main enabled 0',
  'config_get_bool network_gateway_enabled main network_gateway_enabled 0',
  'config_get_bool authentication_enabled main authentication_enabled 0',
  'config_get_bool package_recovery_enabled main package_recovery_enabled 0',
  '[ "$package_recovery_enabled" -eq 0 ] || [ "$authentication_enabled" -eq 1 ] || return 1',
  'ELYSIUMD_PACKAGE_JOURNAL_ROOT=/etc/elysium/package-transactions',
  'config_get_bool package_workload_recovery_enabled main package_workload_recovery_enabled 0',
  '[ "$package_workload_recovery_enabled" -eq 0 ] || [ "$package_recovery_enabled" -eq 1 ] || return 1',
  'ELYSIUMD_PACKAGE_WORKLOAD_RECOVERY=1',
  'ELYSIUMD_PACKAGE_RPCD_UPGRADE=1',
  'ELYSIUMD_PACKAGE_CONFIGURATION=$package_configuration',
  'ELYSIUMD_PACKAGE_ARTIFACT_CACHE=$package_artifact_cache',
  'ELYSIUMD_PACKAGE_STAGING_PARENT=$package_staging_parent',

  '[ "$network_gateway_enabled" -eq 0 ] || [ "$authentication_enabled" -eq 1 ] || return 1',
  'ELYSIUMD_SOURCE=openwrt',
  'bind_address=127.0.0.1:9080',
  'ELYSIUMD_BIND="$bind_address"',
  'config_get_bool console_enabled main console_enabled 0',
  'ELYSIUMD_CONSOLE=1',
  'ELYSIUMD_NETWORK_GATEWAY=1',
  'ELYSIUMD_AUTH_CREDENTIAL=/etc/elysium/auth/admin.json',
  'procd_set_param respawn 3600 5 5'
)
foreach ($fragment in $requiredInitFragments) {
  if (-not $init.Contains($fragment)) {
    throw "procd service is missing required fragment: $fragment"
  }
}

if ($init -match '(?im)\b(uci\s+(set|commit)|ifup|ifdown|reboot|sysupgrade|opkg|apk)\b' -or
    $init.Contains('0.0.0.0') -or $init.Contains('[::]')) {
  throw 'procd service contains a forbidden configuration, network, package, reboot, or non-loopback action.'
}

if (-not $OutputDirectory) {
  $OutputDirectory = Join-Path $projectRoot ".tmp\openwrt-package-staging\elysiumd-$($actualHash.Substring(0, 12))"
}
$resolvedOutputDirectory = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
$rootDirectory = Join-Path $resolvedOutputDirectory 'root'
$binaryOutput = Join-Path $rootDirectory 'usr\sbin\elysiumd'
$networkBinaryOutput = Join-Path $rootDirectory 'usr\sbin\elysium-networkd'
$configOutput = Join-Path $rootDirectory 'etc\config\elysiumd'
$initOutput = Join-Path $rootDirectory 'etc\init.d\elysiumd'
$networkInitOutput = Join-Path $rootDirectory 'etc\init.d\elysium-networkd'
$recoveryInitOutput = Join-Path $rootDirectory 'etc\init.d\elysium-network-recovery'
$managedRpcdInitOutput = Join-Path $rootDirectory 'etc\init.d\elysium-package-rpcd'
$passwordSetupOutput = Join-Path $rootDirectory 'usr\sbin\elysium-set-admin-password'
$nativeApplicationOutput = Join-Path $rootDirectory 'usr\share\elysium\applications\elysium.system.json'

foreach ($directory in @(
  (Split-Path -Parent $binaryOutput),
  (Split-Path -Parent $configOutput),
  (Split-Path -Parent $initOutput),
  (Split-Path -Parent $nativeApplicationOutput),
  (Join-Path $rootDirectory 'etc\elysium\package-transactions'),
  (Join-Path $rootDirectory 'etc\elysium\service-release')
)) {
  New-Item -ItemType Directory -Path $directory -Force | Out-Null
}

Copy-Item -LiteralPath $resolvedArtifactPath -Destination $binaryOutput -Force
Copy-Item -LiteralPath $networkArtifactPath -Destination $networkBinaryOutput -Force
Copy-Item -LiteralPath $configPath -Destination $configOutput -Force
Copy-Item -LiteralPath $initPath -Destination $initOutput -Force
Copy-Item -LiteralPath $networkInitPath -Destination $networkInitOutput -Force
Copy-Item -LiteralPath $recoveryInitPath -Destination $recoveryInitOutput -Force
Copy-Item -LiteralPath $managedRpcdInitPath -Destination $managedRpcdInitOutput -Force
Copy-Item -LiteralPath $passwordSetupPath -Destination $passwordSetupOutput -Force
Copy-Item -LiteralPath $nativeApplicationPath -Destination $nativeApplicationOutput -Force
if ($ChatBuildDirectory) {
  foreach ($file in $chatFiles) {
    $output = Join-Path $rootDirectory $file.path.TrimStart('/')
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $output))
    Copy-Item -LiteralPath (Join-Path $packageDirectory ('files/' + $file.input)) -Destination $output -Force
  }
  $chatRoot = Join-Path $rootDirectory 'usr/lib/elysium-chat'
  Copy-Item -LiteralPath (Join-Path $ChatBuildDirectory 'native-jail') -Destination $chatRoot -Force
  foreach ($name in @('browser-worker.gz', 'browser-engine.gz')) {
    Copy-Item -LiteralPath (Join-Path $ChatBuildDirectory "chat-browser-seeds/$name") -Destination $chatRoot -Force
  }
}

$manifest = [ordered]@{
  package = 'elysiumd'
  version = '0.1.0'
  architecture = 'x86_64'
  candidateSha256 = $actualHash
  defaultEnabled = $false
  packageRecoveryDefaultEnabled = $false
  packageManagedRpcdDefaultEnabled = $false
  packageRpcdUpgradeDefaultEnabled = $false
  directories = @(
    [ordered]@{ path = '/etc/elysium/package-transactions'; mode = '0700' },
    [ordered]@{ path = '/etc/elysium/service-release'; mode = '0700' }
    [ordered]@{ path = '/usr/share/elysium/applications'; mode = '0755' }
  )
  bindAddress = '127.0.0.1:9080'
  files = @(
    [ordered]@{ path = '/usr/sbin/elysiumd'; mode = '0755' },
    [ordered]@{ path = '/usr/sbin/elysium-networkd'; mode = '0755' },
    [ordered]@{ path = '/usr/sbin/elysium-set-admin-password'; mode = '0755' },
    [ordered]@{ path = '/etc/config/elysiumd'; mode = '0600' },
    [ordered]@{ path = '/etc/init.d/elysiumd'; mode = '0755' },
    [ordered]@{ path = '/etc/init.d/elysium-networkd'; mode = '0755' },
    [ordered]@{ path = '/etc/init.d/elysium-network-recovery'; mode = '0755' },
    [ordered]@{ path = '/etc/init.d/elysium-package-rpcd'; mode = '0755' }
    [ordered]@{ path = '/usr/share/elysium/applications/elysium.system.json'; mode = '0644' }
  )
}
$manifestPath = Join-Path $resolvedOutputDirectory 'manifest.json'
if ($ChatBuildDirectory) {
  $manifest.files += @($chatFiles | ForEach-Object { [ordered]@{ path = $_.path; mode = $_.mode } })
  foreach ($name in @('native-jail', 'browser-engine.gz', 'browser-worker.gz')) {
    $mode = if ($name -eq 'native-jail') { '0755' } else { '0644' }
    $manifest.files += [ordered]@{ path = "/usr/lib/elysium-chat/$name"; mode = $mode }
  }
}
$manifestJson = $manifest | ConvertTo-Json -Depth 5
[IO.File]::WriteAllText($manifestPath, $manifestJson, [Text.UTF8Encoding]::new($false))

[pscustomobject]@{
  StagingRoot = $rootDirectory
  Manifest = $manifestPath
  CandidateBytes = $bytes.Length
  CandidateSha256 = $actualHash
  NetworkCandidateSha256 = $networkActualHash
  DefaultEnabled = $false
  BindAddress = '127.0.0.1:9080'
  DeviceChanged = $false
}
