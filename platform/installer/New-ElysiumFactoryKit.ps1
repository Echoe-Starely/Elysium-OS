#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ImageManifest,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedImageSha256,
    [Parameter(Mandatory)][string]$OutputZip,
    [string]$DotnetPath = 'dotnet'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2

function Assert-PlainPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Installation kit paths cannot contain links.'
        }
        $item = if ($item -is [IO.DirectoryInfo]) { $item.Parent } else { $item.Directory }
    }
}

$manifestPath = (Resolve-Path -LiteralPath $ImageManifest).ProviderPath
Assert-PlainPath $manifestPath
if ((Get-Item -LiteralPath $manifestPath).Length -gt 65536) {
    throw 'Image manifest is too large.'
}
$manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
$sha = [Security.Cryptography.SHA256]::Create()
try { $manifestSha256 = [BitConverter]::ToString($sha.ComputeHash($manifestBytes)).Replace('-','').ToLowerInvariant() }
finally { $sha.Dispose() }
$manifest = [Text.Encoding]::UTF8.GetString($manifestBytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
if ($manifest.PSObject.Properties.Name -contains 'fixtureAccess' -or
    $manifest.sshDefault -cne 'disabled' -or $manifest.configurationSchema -ne 2 -or
    $manifest.image.filename -cnotin @('elysium-os-x86-64-uefi-ab-development.img','elysium-os-x86-64-uefi-single-development.img') -or
    $manifest.image.sha256 -cne $ExpectedImageSha256.ToLowerInvariant()) {
    throw 'The kit requires a verified factory image with SSH disabled and without fixture access.'
}

$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputZip)
if ([IO.Path]::GetExtension($output) -ine '.zip' -or (Test-Path -LiteralPath $output)) {
    throw 'Specify a new output ZIP.'
}
$parent = Split-Path -Parent $output
Assert-PlainPath $parent
$compressed = $manifest.PSObject.Properties.Name -contains 'compressedImage'
$payload = if ($compressed) { $manifest.compressedImage } else { $manifest.image }
if ($compressed -and ($payload.format -cne 'gzip' -or
    $payload.filename -cne ($manifest.image.filename + '.gz') -or
    $payload.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $payload.bytes -le 0 -or
    $payload.bytes -gt $manifest.image.bytes)) {
    throw 'The compressed factory payload metadata is invalid.'
}
if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($output)).AvailableFreeSpace -lt ($payload.bytes + 64MB)) {
    throw 'Insufficient space for the installation kit.'
}

$installer = Join-Path $PSScriptRoot 'Install-ElysiumFactory.ps1'
$imagePath = Join-Path (Split-Path -Parent $manifestPath) $payload.filename
$inputs = [ordered]@{
    'image.json' = $manifestPath
    'Install-ElysiumFactory.ps1' = $installer
    'FactoryImage.cs' = (Join-Path $PSScriptRoot 'FactoryImage.cs')
    'Show-ElysiumSetup.ps1' = (Join-Path $PSScriptRoot 'Show-ElysiumSetup.ps1')
    'FIRST_START.md' = (Join-Path $PSScriptRoot 'FIRST_START.md')
}
$inputs[$payload.filename] = $imagePath
foreach ($path in $inputs.Values) { Assert-PlainPath $path }
$inspection = & $installer -ImageManifest $manifestPath -AllowDevelopment
if ($inspection.status -cne 'VERIFIED' -or !$inspection.readOnly) {
    throw 'Factory image inspection failed.'
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$compiler = Join-Path $env:WINDIR 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
$launcher = Join-Path $PSScriptRoot 'SetupLauncher.cs'
Assert-PlainPath $launcher
$buildName = '.elysium-kit-' + [Guid]::NewGuid().ToString('N')
$temp = Join-Path $parent ($buildName + '.incoming')
$setupBinary = Join-Path $parent ($buildName + '.exe')
$useNative = $compressed -and $manifest.image.filename -ceq 'elysium-os-x86-64-uefi-single-development.img' -and
    $manifest.PSObject.Properties.Name -contains 'installLayout'
$nativeBuild = $null
$ownsTemp = $false
$hashes = [ordered]@{}
try {
    if ($useNative) {
        $nativeBuild = Join-Path ([IO.Path]::GetTempPath()) $buildName
        $null = New-Item -ItemType Directory -Path $nativeBuild -ErrorAction Stop
        $pin = Join-Path $nativeBuild 'InstallerBuild.g.cs'
        $pinSource = 'namespace Elysium.Installation.Native; internal static class InstallerBuild { internal const string ManifestSha256 = "' + $manifestSha256 + '"; }'
        [IO.File]::WriteAllText($pin,$pinSource)
        $published = Join-Path $nativeBuild 'published'
        $project = Join-Path $PSScriptRoot 'native/ElysiumSetup.csproj'
        $artifacts = Join-Path $nativeBuild 'artifacts'
        # The native installer uses only public Microsoft SDK packs. Ignore unrelated per-user sources.
        $config = Join-Path $nativeBuild 'NuGet.Config'
        [IO.File]::WriteAllText($config,'<configuration><packageSources><clear/><add key="nuget.org" value="https://api.nuget.org/v3/index.json"/></packageSources></configuration>')
        & $DotnetPath restore $project -r win-x64 --configfile $config --artifacts-path $artifacts "-p:InstallerBuildInfo=$pin" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not restore the native Windows PE toolchain.' }
        & $DotnetPath publish $project -c Release -r win-x64 --no-restore --artifacts-path $artifacts -o $published "-p:InstallerBuildInfo=$pin" | Out-Host
        if ($LASTEXITCODE -ne 0) { throw 'Could not publish the native Windows PE installer.' }
        $inputs['Elysium-OS-Setup.exe'] = Join-Path $published 'Elysium-OS-Setup.exe'
        foreach ($notice in 'DOTNET-LICENSE.TXT','DOTNET-THIRD-PARTY-NOTICES.TXT') {
            $inputs[$notice] = Join-Path $published $notice
        }
        foreach ($library in Get-ChildItem -LiteralPath $published -File -Filter '*.dll') {
            $inputs[$library.Name] = $library.FullName
        }
    } else {
        & $compiler /nologo /target:winexe /platform:x64 /optimize+ /warnaserror+ /codepage:65001 /reference:System.Windows.Forms.dll "/out:$setupBinary" $launcher
        if ($LASTEXITCODE -ne 0 -or !(Test-Path -LiteralPath $setupBinary -PathType Leaf)) { throw 'The graphical installer could not be built.' }
        $inputs['Elysium-OS-Setup.exe'] = $setupBinary
    }
    $outputStream = [IO.File]::Open($temp,[IO.FileMode]::CreateNew,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $ownsTemp = $true
    try {
        $zip = [IO.Compression.ZipArchive]::new($outputStream,[IO.Compression.ZipArchiveMode]::Create,$true)
        try {
            foreach ($name in $inputs.Keys) {
                $source = [IO.File]::Open($inputs[$name],[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                try {
                    $sha = [Security.Cryptography.SHA256]::Create()
                    try { $hashes[$name] = [BitConverter]::ToString($sha.ComputeHash($source)).Replace('-','').ToLowerInvariant() }
                    finally { $sha.Dispose() }
                    $source.Position = 0
                    $entry = $zip.CreateEntry($name,[IO.Compression.CompressionLevel]::Fastest)
                    $stream = $entry.Open()
                    try { $source.CopyTo($stream,1MB) } finally { $stream.Dispose() }
                } finally { $source.Dispose() }
            }
        } finally { $zip.Dispose() }
        $outputStream.Flush($true)
    } finally { $outputStream.Dispose() }

    if ($hashes['image.json'] -cne $manifestSha256 -or $inspection.imageSha256 -cne $manifest.image.sha256 -or
        $hashes[$payload.filename] -cne $payload.sha256) {
        throw 'The image or manifest changed after inspection.'
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($temp)
    try {
        if ($zip.Entries.Count -ne $inputs.Count) { throw 'Unexpected files in the installation kit.' }
        foreach ($name in $inputs.Keys) {
            $entry = $zip.GetEntry($name)
            if (!$entry) { throw 'A required installation file is absent from the ZIP.' }
            $stream = $entry.Open()
            $sha = [Security.Cryptography.SHA256]::Create()
            try { $actual = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
            finally { $sha.Dispose(); $stream.Dispose() }
            if ($actual -cne $hashes[$name]) { throw 'Archived file bytes differ from the source.' }
        }
    } finally { $zip.Dispose() }
    [IO.File]::Move($temp,$output)
    $ownsTemp = $false
    [pscustomobject]@{
        status = 'VERIFIED'
        development = $true
        packageVersion = $manifest.package.version
        imageSha256 = $inspection.imageSha256
        compressedImageIncluded = $compressed
        payloadFilename = $payload.filename
        zip = $output
        zipBytes = (Get-Item -LiteralPath $output).Length
        zipSha256 = (Get-FileHash -LiteralPath $output -Algorithm SHA256).Hash.ToLowerInvariant()
        entries = $hashes
    }
} finally {
    if ($ownsTemp) { Remove-Item -LiteralPath $temp }
    if (Test-Path -LiteralPath $setupBinary) { Remove-Item -LiteralPath $setupBinary }
    if ($nativeBuild -and (Test-Path -LiteralPath $nativeBuild)) {
        $resolved = (Resolve-Path -LiteralPath $nativeBuild).ProviderPath
        $tempRoot = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).ProviderPath.TrimEnd('\')
        if ((Split-Path -Parent $resolved) -ieq $tempRoot -and (Split-Path -Leaf $resolved) -ceq $buildName) {
            Assert-PlainPath $resolved
            Remove-Item -LiteralPath $resolved -Recurse -Force
        }
    }
}
