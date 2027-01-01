[CmdletBinding()]
param(
    [ValidatePattern('^v1\.\d+\.\d+$')][string]$Version = 'v1.19.34',
    [ValidateSet('amd64','arm64')][string]$Architecture,
    [string]$Destination
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (!$Destination) { $Destination = Join-Path $PSScriptRoot '../src-tauri/resources' }
if (!$Architecture) {
    $Architecture = switch ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
        'X64' { 'amd64' }
        'Arm64' { 'arm64' }
        default { throw 'IceDesk requires x64 or arm64 Windows.' }
    }
}
$releaseAsset = if ($Architecture -eq 'amd64') { "mihomo-windows-amd64-v1-$Version.zip" } else { "mihomo-windows-arm64-$Version.zip" }
$destinationPath = (New-Item -ItemType Directory -Force -Path $Destination).FullName
$stage = (New-Item -ItemType Directory -Path ([IO.Path]::Combine([IO.Path]::GetTempPath(), 'icedesk-' + [guid]::NewGuid()))).FullName
$headers = @{ 'User-Agent' = 'IceDesk'; Accept = 'application/vnd.github+json' }
function Save-ReleaseAsset($Release, [string]$Name) {
    $asset = $Release.assets | Where-Object name -CEQ $Name | Select-Object -First 1
    if (!$asset) { throw "Official release is missing $Name." }
    $path = Join-Path $stage $Name
    Invoke-WebRequest -UseBasicParsing -Uri $asset.browser_download_url -OutFile $path
    if ($asset.digest -match '^sha256:(.+)$' -and (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash -ine $Matches[1]) {
        throw "Checksum verification failed for $Name."
    }
    $path
}
try {
    $release = Invoke-RestMethod -Headers $headers -Uri "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/$Version"
    $geo = Invoke-RestMethod -Headers $headers -Uri 'https://api.github.com/repos/MetaCubeX/meta-rules-dat/releases/tags/latest'
    $archive = Save-ReleaseAsset $release $releaseAsset
    $assets = @('geoip.dat','geosite.dat','country.mmdb') | ForEach-Object { Save-ReleaseAsset $geo $_ }
    Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $stage 'core')
    $exe = Get-ChildItem -LiteralPath (Join-Path $stage 'core') -Filter 'mihomo*.exe' -File -Recurse | Select-Object -First 1
    if (!$exe) { throw 'Mihomo executable missing from archive.' }
    $tunnelArchive = Join-Path $stage 'wintun.zip'
    Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $tunnelArchive
    Expand-Archive -LiteralPath $tunnelArchive -DestinationPath (Join-Path $stage 'tunnel')
    $tunnel = Join-Path $stage "tunnel/wintun/bin/$Architecture/wintun.dll"
    if (!(Test-Path -LiteralPath $tunnel -PathType Leaf)) { throw 'Wintun DLL missing from archive.' }
    Copy-Item -LiteralPath $exe.FullName -Destination (Join-Path $destinationPath 'mihomo.exe') -Force
    Copy-Item -LiteralPath $tunnel -Destination $destinationPath -Force
    Copy-Item -LiteralPath $assets -Destination $destinationPath -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../src-tauri/icons/icon.ico') -Destination $destinationPath -Force
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../docs/THIRD_PARTY_NOTICES.md') -Destination (Join-Path $destinationPath 'THIRD-PARTY-NOTICES.md') -Force
    Write-Host "Installed Mihomo $Version ($Architecture), Geo data and Wintun to $destinationPath"
} finally {
    if ([IO.Path]::GetDirectoryName($stage).TrimEnd('\') -ieq ([IO.Path]::GetTempPath()).TrimEnd('\') -and [IO.Path]::GetFileName($stage) -match '^icedesk-[0-9a-f-]{36}$') {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}
