<#
.SYNOPSIS
    Builds and publishes AegisGuard as a Windows x64 executable.
.PARAMETER SelfContained
    Bundles the .NET 8 Desktop runtime into a standalone single-file AegisGuard.exe
    so target Windows PCs do not need .NET 8 installed.
.EXAMPLE
    .\scripts\build-windows.ps1
    .\scripts\build-windows.ps1 -SelfContained
#>
param(
    [switch]$SelfContained
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$appProj = Join-Path $repoRoot 'src\AegisGuard.App\AegisGuard.App.csproj'
$testProj = Join-Path $repoRoot 'tests\AegisGuard.Core.Tests\AegisGuard.Core.Tests.csproj'
$outDir = Join-Path $repoRoot 'dist\win-x64'

Write-Host "==> Running AegisGuard.Core unit tests..." -ForegroundColor Cyan
dotnet test $testProj -c Release --nologo

$scFlag = if ($SelfContained) { 'true' } else { 'false' }
Write-Host "==> Publishing AegisGuard.exe (win-x64, SelfContained=$scFlag)..." -ForegroundColor Cyan

dotnet publish $appProj `
    -c Release `
    -r win-x64 `
    --self-contained $scFlag `
    -p:PublishSingleFile=true `
    -p:IncludeNativeLibrariesForSelfExtract=true `
    -o $outDir `
    --nologo

Write-Host "`nDone! Windows executable published to: $outDir\AegisGuard.exe" -ForegroundColor Green
