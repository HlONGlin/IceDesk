$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$tauri = Join-Path $root 'src-tauri'
$config = Get-Content -LiteralPath (Join-Path $tauri 'tauri.conf.json') -Raw | ConvertFrom-Json
$version = $config.version
$release = Join-Path $tauri 'target/release'
$exe = Join-Path $release 'icedesk.exe'
if ((Get-Item -LiteralPath $exe).VersionInfo.ProductVersion -ne $version) {
    throw "Build IceDesk $version before packaging."
}
$prefix = "IceDesk_${version}_x64"
$output = (New-Item -ItemType Directory -Path (Join-Path $release "packages-$version") -Force).FullName
$fullConfig = Join-Path $release 'full-edition.json'
$resources = @($config.bundle.resources)
$fullResources = $resources + 'resources/mihomo.exe'
@{bundle=@{resources=$fullResources}} | ConvertTo-Json -Depth 4 |
    Set-Content -LiteralPath $fullConfig -Encoding ASCII

Add-Type -AssemblyName System.IO.Compression.FileSystem
function New-PortableArchive([string]$Name, [string[]]$Files) {
    $path = Join-Path $output $Name
    $temp = "$path.$([guid]::NewGuid()).tmp"
    $zip = [IO.Compression.ZipFile]::Open($temp, 'Create')
    try {
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $exe, 'IceDesk.exe')
        foreach ($relative in $Files) {
            $source = Get-Item -LiteralPath (Join-Path $tauri $relative)
            $entries = if ($source.PSIsContainer) {
                Get-ChildItem -LiteralPath $source.FullName -File -Recurse
            } else { $source }
            foreach ($entry in $entries) {
                $key = $entry.FullName.Substring($tauri.Length + 1).Replace('\','/')
                [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $entry.FullName, $key)
            }
        }
    } finally {
        $zip.Dispose()
    }
    Move-Item -LiteralPath $temp -Destination $path -Force
    Get-Item -LiteralPath $path
}

function New-EditionInstallers([string]$Edition, [string[]]$Options) {
    Push-Location $root
    try {
        & pnpm exec tauri bundle @Options | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "Failed to bundle $Edition" }
    } finally {
        Pop-Location
    }
    $setup = if ($Edition -eq 'full') { "$prefix-setup-full.exe" } else { "$prefix-lite-setup.exe" }
    Copy-Item -LiteralPath (Join-Path $release "bundle/nsis/$prefix-setup.exe") -Destination (Join-Path $output $setup) -Force -PassThru
    Copy-Item -LiteralPath (Join-Path $release "bundle/msi/${prefix}_en-US.msi") -Destination (Join-Path $output "$prefix-${Edition}_en-US.msi") -Force -PassThru
}

$packages = @(
    New-PortableArchive "$prefix-lite-portable.zip" $resources
    New-PortableArchive "$prefix-portable-full.zip" $fullResources
    New-EditionInstallers 'lite' @()
    New-EditionInstallers 'full' @('--config', $fullConfig)
)
$packages | ForEach-Object {
    $hash = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($_.Name)"
} | Set-Content -LiteralPath (Join-Path $output 'SHA256SUMS.txt') -Encoding ASCII
Write-Host "Created packages in $output"
