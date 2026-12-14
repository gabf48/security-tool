<#
.SYNOPSIS
    Build script for Security Scanner

.DESCRIPTION
    Builds the Tauri application for Windows (MSI + Portable EXE)

.PREREQUISITES
    - Rust (stable): https://rustup.rs/
    - Node.js 18+: https://nodejs.org/
    - Tauri CLI: cargo install tauri-cli
    - Visual Studio 2022 with C++ workload
#>

param(
    [switch]$Dev,
    [switch]$Release,
    [switch]$Clean,
    [string]$Target = "x86_64-pc-windows-msvc"
)

$ErrorActionPreference = "Stop"

Write-Host "===========================================" -ForegroundColor Cyan
Write-Host "   Security Scanner Build Script" -ForegroundColor Cyan
Write-Host "===========================================" -ForegroundColor Cyan

# Check prerequisites
function Check-Prerequisites {
    Write-Host "`nChecking prerequisites..." -ForegroundColor Yellow

    $checks = @(
        @{ Name = "Rust"; Cmd = "rustc --version" },
        @{ Name = "Cargo"; Cmd = "cargo --version" },
        @{ Name = "Node.js"; Cmd = "node --version" },
        @{ Name = "npm"; Cmd = "npm --version" },
        @{ Name = "Tauri CLI"; Cmd = "tauri --version" }
    )

    foreach ($check in $checks) {
        try {
            $output = Invoke-Expression $check.Cmd
            Write-Host "  ✓ $($check.Name): $output" -ForegroundColor Green
        } catch {
            Write-Host "  ✗ $($check.Name): NOT FOUND" -ForegroundColor Red
            throw "Missing prerequisite: $($check.Name)"
        }
    }
}

# Clean build artifacts
function Clean-Build {
    Write-Host "`nCleaning build artifacts..." -ForegroundColor Yellow
    $dirs = @(
        "src-tauri\target",
        "dist",
        "node_modules"
    )
    foreach ($dir in $dirs) {
        if (Test-Path $dir) {
            Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue
            Write-Host "  Removed: $dir"
        }
    }
}

# Install dependencies
function Install-Dependencies {
    Write-Host "`nInstalling dependencies..." -ForegroundColor Yellow

    if (-not (Test-Path "node_modules")) {
        Write-Host "  Running npm install..."
        npm install
    } else {
        Write-Host "  node_modules exists, skipping npm install"
    }

    Write-Host "  Rust dependencies will be fetched during build"
}

# Generate icons
function Generate-Icons {
    Write-Host "`nGenerating icons..." -ForegroundColor Yellow
    if (Test-Path "generate-icons.ps1") {
        & .\generate-icons.ps1
    } else {
        Write-Warning "generate-icons.ps1 not found, skipping icon generation"
    }
}

# Build application
function Build-App {
    Write-Host "`nBuilding application..." -ForegroundColor Yellow

    $args = @()
    if ($Release) { $args += "--release" }
    if ($Target) { $args += "--target $Target" }

    $cmd = "tauri build $($args -join ' ')"
    Write-Host "  Running: $cmd"

    try {
        Invoke-Expression $cmd
        Write-Host "`nBuild completed successfully!" -ForegroundColor Green
    } catch {
        Write-Error "Build failed: $_"
        throw $_
    }
}

# Show output locations
function Show-Output {
    Write-Host "`n===========================================" -ForegroundColor Cyan
    Write-Host "   Build Output" -ForegroundColor Cyan
    Write-Host "===========================================" -ForegroundColor Cyan

    $basePath = "src-tauri\target\$Target\release\bundle"

    $files = @(
        "$basePath\msi\*.msi",
        "$basePath\nsis\*.exe",
        "$basePath\exe\*.exe"
    )

    foreach ($pattern in $files) {
        $items = Get-ChildItem $pattern -ErrorAction SilentlyContinue
        foreach ($item in $items) {
            $size = [math]::Round($item.Length / 1MB, 2)
            Write-Host "  [$size MB] $($item.FullName)" -ForegroundColor Green
        }
    }
}

# Main
try {
    if ($Clean) { Clean-Build }
    Check-Prerequisites
    Install-Dependencies
    Generate-Icons

    if ($Dev) {
        Write-Host "`nStarting development server..." -ForegroundColor Yellow
        tauri dev
    } else {
        Build-App
        Show-Output
    }

} catch {
    Write-Host "`nBuild failed!" -ForegroundColor Red
    Write-Error $_
    exit 1
}