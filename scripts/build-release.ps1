[CmdletBinding()]
param(
    [switch]$SwapExe,
    [switch]$PackZip,
    [switch]$Launch
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$packagePath = Join-Path $root 'package.json'
$package = Get-Content -LiteralPath $packagePath -Raw | ConvertFrom-Json
$version = [string]$package.version

function Invoke-Step {
    param(
        [string]$Name,
        [string]$Command,
        [string[]]$Arguments
    )

    Write-Host ("==> {0}" -f $Name)
    Push-Location $root
    try {
        & $Command @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw ("{0} failed with exit code {1}" -f $Name, $LASTEXITCODE)
        }
    }
    finally {
        Pop-Location
    }
}

Invoke-Step 'TypeScript typecheck' 'pnpm' @('typecheck')
Invoke-Step 'Frontend tests' 'pnpm' @('test')
Invoke-Step 'Rust workspace tests' 'cargo' @('test', '--workspace', '--manifest-path', 'src-tauri\Cargo.toml')
Invoke-Step 'Tauri release build' 'pnpm' @('tauri', 'build', '--no-bundle')

$builtExe = Join-Path $root 'src-tauri\target\release\icedesk.exe'
$rootExe = Join-Path $root 'IceDesk.exe'
if ($SwapExe) {
    if (-not (Test-Path -LiteralPath $builtExe -PathType Leaf)) {
        throw ("Built executable was not found at {0}" -f $builtExe)
    }
    $running = Get-Process -Name 'IceDesk' -ErrorAction SilentlyContinue
    if ($running) {
        $running | Stop-Process -Force
        Start-Sleep -Milliseconds 900
    }
    Copy-Item -LiteralPath $builtExe -Destination $rootExe -Force
    Write-Host ("Replaced {0}" -f $rootExe)
    if ($Launch) {
        Start-Process -FilePath $rootExe
        Write-Host ("Launched {0}" -f $rootExe)
    }
}

if ($PackZip) {
    & (Join-Path $PSScriptRoot 'package-windows.ps1')
}

Write-Host ("Release build completed for version {0}" -f $version)
