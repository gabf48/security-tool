<#
.SYNOPSIS
    Generates icon files from SVG for Tauri build

.DESCRIPTION
    Uses ImageMagick or Inkscape to convert SVG to PNG/ICO formats required by Tauri

.PREREQUISITES
    - ImageMagick: `winget install ImageMagick.ImageMagick`
    - OR Inkscape: `winget install Inkscape.Inkscape`
#>

param(
    [string]$SvgPath = "src-tauri\icons\icon.svg",
    [string]$OutputDir = "src-tauri\icons"
)

if (-not (Test-Path $SvgPath)) {
    Write-Error "SVG file not found: $SvgPath"
    exit 1
}

# Check for ImageMagick
$magick = Get-Command magick -ErrorAction SilentlyContinue
$convert = Get-Command convert -ErrorAction SilentlyContinue
$inkscape = Get-Command inkscape -ErrorAction SilentlyContinue

if ($magick) {
    $cmd = $magick.Source
    Write-Host "Using ImageMagick: $cmd"

    # Generate PNGs
    & $cmd $SvgPath -resize 32x32 "$OutputDir\32x32.png"
    & $cmd $SvgPath -resize 128x128 "$OutputDir\128x128.png"
    & $cmd $SvgPath -resize 256x256 "$OutputDir\128x128@2x.png"

    # Generate ICO (multi-resolution)
    & $cmd $SvgPath -resize 16x16 "$OutputDir\icon_16.png"
    & $cmd $SvgPath -resize 32x32 "$OutputDir\icon_32.png"
    & $cmd $SvgPath -resize 48x48 "$OutputDir\icon_48.png"
    & $cmd $SvgPath -resize 256x256 "$OutputDir\icon_256.png"
    & $cmd "$OutputDir\icon_16.png" "$OutputDir\icon_32.png" "$OutputDir\icon_48.png" "$OutputDir\icon_256.png" "$OutputDir\icon.ico"

    # Cleanup temp files
    Remove-Item "$OutputDir\icon_*.png" -ErrorAction SilentlyContinue

} elseif ($inkscape) {
    $cmd = $inkscape.Source
    Write-Host "Using Inkscape: $cmd"

    & $cmd $SvgPath --export-type=png --export-filename="$OutputDir\32x32.png" -w 32 -h 32
    & $cmd $SvgPath --export-type=png --export-filename="$OutputDir\128x128.png" -w 128 -h 128
    & $cmd $SvgPath --export-type=png --export-filename="$OutputDir\128x128@2x.png" -w 256 -h 256

    # For ICO, create PNGs and use ImageMagick if available, otherwise just copy largest as ICO
    & $cmd $SvgPath --export-type=png --export-filename="$OutputDir\icon_256.png" -w 256 -h 256
    Copy-Item "$OutputDir\icon_256.png" "$OutputDir\icon.ico"
    Remove-Item "$OutputDir\icon_256.png" -ErrorAction SilentlyContinue

} else {
    Write-Warning "Neither ImageMagick nor Inkscape found."
    Write-Host "Install one of:"
    Write-Host "  winget install ImageMagick.ImageMagick"
    Write-Host "  winget install Inkscape.Inkscape"
    Write-Host ""
    Write-Host "Or manually convert icon.svg to:"
    Write-Host "  - 32x32.png (32x32)"
    Write-Host "  - 128x128.png (128x128)"
    Write-Host "  - 128x128@2x.png (256x256)"
    Write-Host "  - icon.ico (multi-res: 16,32,48,256)"
    exit 1
}

Write-Host "Icons generated successfully!" -ForegroundColor Green