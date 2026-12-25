#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageZip,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSha256,
    [string]$OutputDirectory,
    [long]$DiskBytes = 128035676160,
    [long]$SystemMiB = 0,
    [long]$ApplicationMiB = 0,
    [string]$DotnetPath = 'dotnet'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$zipPath = (Resolve-Path -LiteralPath $PackageZip).ProviderPath
if ((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash -ine $ExpectedSha256) { throw 'Unexpected PE archive SHA-256.' }
if (!$OutputDirectory) { $OutputDirectory = Join-Path ([IO.Path]::GetTempPath()) ('elysium-native-pe-qa-' + [guid]::NewGuid().ToString('N')) }
$output = [IO.Path]::GetFullPath($OutputDirectory)
if ($output -notmatch '^[A-Za-z]:\\' -or (Test-Path -LiteralPath $output)) { throw 'Choose a new local test directory.' }
[void][IO.Directory]::CreateDirectory($output)

Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive = [IO.Compression.ZipFile]::OpenRead($zipPath)
try {
    $entries = @($archive.Entries | Where-Object { $_.FullName -ceq 'image.json' })
    if ($entries.Count -ne 1 -or $entries[0].Length -gt 65536) { throw 'Invalid PE image manifest.' }
    $stream = $entries[0].Open()
    $hash = [Security.Cryptography.SHA256]::Create()
    try { $pin = [BitConverter]::ToString($hash.ComputeHash($stream)).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $hash.Dispose() }
} finally { $archive.Dispose() }

$buildInfo = Join-Path $output 'InstallerBuild.g.cs'
[IO.File]::WriteAllText($buildInfo, ('namespace Elysium.Installation.Native; internal static class InstallerBuild {{ internal const string ManifestSha256 = "{0}"; }}' -f $pin))
$project = Join-Path $PSScriptRoot 'NativeFactoryPackage\NativeFactoryPackage.csproj'
$publish = Join-Path $output 'published'
& $DotnetPath publish $project -c Release -r win-x64 --artifacts-path (Join-Path $output 'artifacts') -o $publish "-p:InstallerBuildInfo=$buildInfo" | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Native AOT test build failed.' }
$proof = Join-Path $output 'proof'
& (Join-Path $publish 'NativeFactoryPackage.exe') $zipPath $proof $DiskBytes $SystemMiB $ApplicationMiB $ExpectedSha256
if ($LASTEXITCODE -ne 0) { throw 'Native package test failed.' }
Get-Content -LiteralPath (Join-Path $proof 'result.json') -Raw | ConvertFrom-Json
