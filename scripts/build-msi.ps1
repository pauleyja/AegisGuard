<#
.SYNOPSIS
    Builds both the standalone ReconDefender.exe and the WiX v5 Windows Installer (.msi) locally on Windows.
.EXAMPLE
    .\scripts\build-msi.ps1 -Version 2.0.0
#>
param(
    [string]$Version = '2.0.0'
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$appProj = Join-Path $repoRoot 'src\AegisGuard.App\AegisGuard.App.csproj'
$publishDir = Join-Path $repoRoot 'dist\publish-x64'
$releaseDir = Join-Path $repoRoot 'dist\release'

New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null

Write-Host "==> Publishing self-contained single-file ReconDefender.exe (v$Version)..." -ForegroundColor Cyan
dotnet publish $appProj `
    -c Release `
    -r win-x64 `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:DebugType=none `
    -p:DebugSymbols=false `
    -p:Version=$Version `
    -o $publishDir `
    --nologo

Copy-Item (Join-Path $publishDir 'ReconDefender.exe') (Join-Path $releaseDir "ReconDefender-$Version-win-x64.exe") -Force

if (-not (Get-Command wix -ErrorAction SilentlyContinue)) {
    Write-Host "==> Installing WiX Toolset v5..." -ForegroundColor Cyan
    dotnet tool install --global wix --version 5.0.2
}

$msiPath = Join-Path $releaseDir "ReconDefender-Setup-$Version-x64.msi"
$iconPath = Join-Path $repoRoot 'src\AegisGuard.App\Assets\ReconDefender.ico'
Write-Host "==> Building Windows Installer MSI: $msiPath..." -ForegroundColor Cyan
wix build (Join-Path $repoRoot 'installer\Package.wxs') `
    -arch x64 `
    -d ProductVersion=$Version `
    -d PublishDir="$publishDir" `
    -d IconPath="$iconPath" `
    -o "$msiPath"

Write-Host "`nDone! Outputs in: $releaseDir" -ForegroundColor Green
Get-ChildItem $releaseDir
