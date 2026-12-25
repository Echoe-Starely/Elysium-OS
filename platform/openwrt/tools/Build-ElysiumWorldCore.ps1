[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$SourceArchive,
    [Parameter(Mandatory)][string]$GoExecutable,
    [Parameter(Mandatory)][string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
$archive = (Resolve-Path -LiteralPath $SourceArchive).Path
$go = (Resolve-Path -LiteralPath $GoExecutable).Path
$output = [IO.Path]::GetFullPath($OutputDirectory)
$patches = [ordered]@{
    patchSha256 = 'mihomo-udp-egress.patch'
    directFakeIpPatchSha256 = 'mihomo-direct-fakeip.patch'
    socks5PreconnectPatchSha256 = 'mihomo-socks5-preconnect.patch'
    requiredFrontPatchSha256 = 'mihomo-required-front.patch'
    providerRefreshPatchSha256 = 'mihomo-provider-refresh.patch'
}
$archiveHash = 'a6a5542bbe4e53d3ded82cf21f8dd31185cb3c2da1dbb223f07c05b97a1bf905'
$version = 'v1.19.34-elysium.6'
$utf8 = [Text.UTF8Encoding]::new($false)

if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $archiveHash) {
    throw 'The Mihomo upstream source archive does not match v1.19.34.'
}
if ((& $go version) -notmatch '^go version go1\.26\.11 ') {
    throw 'Use the Go 1.26.11 toolchain for the pinned World core.'
}

$scratch = Join-Path $output ('.build-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($scratch)
& tar -xzf $archive -C $scratch
if ($LASTEXITCODE) { throw 'Could not extract the verified Mihomo source archive.' }
$source = Join-Path $scratch 'MetaCubeX-mihomo-0455d0d'
$builtCore = Join-Path $scratch 'mihomo'
$settings = @{
    CGO_ENABLED = '0'
    GOOS = 'linux'
    GOARCH = 'amd64'
    GOAMD64 = 'v1'
    GOENV = 'off'
    GOEXPERIMENT = ''
    GOFLAGS = ''
    GOPRIVATE = ''
    GONOPROXY = ''
    GONOSUMDB = ''
    GOPROXY = 'https://proxy.golang.org'
    GOSUMDB = 'sum.golang.org'
    GOTOOLCHAIN = 'local'
    GOWORK = 'off'
    GIT_CEILING_DIRECTORIES = $scratch
}
$previous = @{}
Push-Location -LiteralPath $source
try {
    foreach ($setting in $settings.GetEnumerator()) {
        $previous[$setting.Key] = [Environment]::GetEnvironmentVariable($setting.Key, 'Process')
        [Environment]::SetEnvironmentVariable($setting.Key, $setting.Value, 'Process')
    }
    $tunnelSource = Join-Path $source 'tunnel/tunnel.go'
    $upstreamTunnelHash = (Get-FileHash -LiteralPath $tunnelSource -Algorithm SHA256).Hash
    foreach ($name in $patches.Values) {
        $patch = Join-Path $PSScriptRoot "../world/$name"
        $normalizedPatch = Join-Path $scratch $name
        [IO.File]::WriteAllText($normalizedPatch, [IO.File]::ReadAllText($patch).Replace("`r`n", "`n"), $utf8)
        & git apply --no-index --whitespace=error $normalizedPatch
        if ($LASTEXITCODE) { throw "Could not apply $name to the pinned World source." }
    }
    if ((Get-FileHash -LiteralPath $tunnelSource -Algorithm SHA256).Hash -eq $upstreamTunnelHash) {
        throw 'The World UDP egress patch was not applied to the pinned source.'
    }
    $linker = "-X github.com/metacubex/mihomo/constant.Version=$version -X github.com/metacubex/mihomo/constant.BuildTime=unknown -w -s -buildid="
    & $go build -mod=readonly -buildvcs=false -tags with_gvisor -trimpath -ldflags $linker -o $builtCore .
    if ($LASTEXITCODE) { throw 'The patched World core did not compile.' }
} finally {
    foreach ($setting in $previous.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($setting.Key, $setting.Value, 'Process')
    }
    Pop-Location
}

$core = Join-Path $output 'mihomo'
Copy-Item -LiteralPath $builtCore -Destination $core -Force
$stagedSource = Join-Path $output 'mihomo-v1.19.34-source.tar.gz'
if ($archive -ne $stagedSource) {
    Copy-Item -LiteralPath $archive -Destination $stagedSource -Force
}
$receipt = [ordered]@{
    coreVersion = $version
    coreSha256 = (Get-FileHash -LiteralPath $core -Algorithm SHA256).Hash.ToLowerInvariant()
    coreSourceSha256 = $archiveHash
    toolchain = 'go1.26.11'
}
foreach ($entry in $patches.GetEnumerator()) {
    $receipt[$entry.Key] = (Get-FileHash -LiteralPath (Join-Path $scratch $entry.Value) -Algorithm SHA256).Hash.ToLowerInvariant()
}
$receipt | ConvertTo-Json -Compress
