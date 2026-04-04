#!/usr/bin/env pwsh
<#
.SYNOPSIS
Copy APK files for release with version naming - Windows PowerShell version of release.sh

.DESCRIPTION
This script copies APK files from build output directories and renames them with version suffix.
It mimics the functionality of the original release.sh bash script for Windows environments.

.PARAMETER Release
The release version string to append to the copied APK files.

.EXAMPLE
.\release.ps1 "v1.0.0"
Copies APK files and appends "v1.0.0" to their names.
#>

param(
    [Parameter(Mandatory=$true, Position=0)]
    [string]$Release
)

# Function to copy file with logging
function Copy-ApkFile {
    param(
        [string]$SourcePath,
        [string]$DestPath
    )
    
    if (Test-Path $SourcePath) {
        Copy-Item -Path $SourcePath -Destination $DestPath -Force
        Write-Host "Copied: $DestPath" -ForegroundColor Green
    } else {
        Write-Warning "Source file not found: $SourcePath"
        Write-Host "Note: This file may not exist yet. You may need to build the release APK first." -ForegroundColor Yellow
    }
}

Write-Host "Shadowsocks Android Release Copy Script" -ForegroundColor Cyan
Write-Host "Release version: $Release" -ForegroundColor Yellow
Write-Host ""

# Mobile APK files
Write-Host "Copying mobile APK files..." -ForegroundColor Cyan

$mobileSrcDir = "mobile\release"
$tvSrcDir = "tv\build\outputs\apk\freedom\release"

# Mobile APKs
Copy-ApkFile -SourcePath "$mobileSrcDir\mobile-armeabi-v7a-release.apk" -DestPath "shadowsocks-armeabi-v7a-$Release.apk"
Copy-ApkFile -SourcePath "$mobileSrcDir\mobile-arm64-v8a-release.apk" -DestPath "shadowsocks-arm64-v8a-$Release.apk"
Copy-ApkFile -SourcePath "$mobileSrcDir\mobile-x86-release.apk" -DestPath "shadowsocks-x86-$Release.apk"
Copy-ApkFile -SourcePath "$mobileSrcDir\mobile-x86_64-release.apk" -DestPath "shadowsocks-x86_64-$Release.apk"
Copy-ApkFile -SourcePath "$mobileSrcDir\mobile-universal-release.apk" -DestPath "shadowsocks--universal-$Release.apk"

# TV APKs
Write-Host ""
Write-Host "Copying TV APK files..." -ForegroundColor Cyan

Copy-ApkFile -SourcePath "$tvSrcDir\tv-freedom-armeabi-v7a-release.apk" -DestPath "shadowsocks-tv-armeabi-v7a-$Release.apk"
Copy-ApkFile -SourcePath "$tvSrcDir\tv-freedom-arm64-v8a-release.apk" -DestPath "shadowsocks-tv-arm64-v8a-$Release.apk"
Copy-ApkFile -SourcePath "$tvSrcDir\tv-freedom-x86-release.apk" -DestPath "shadowsocks-tv-x86-$Release.apk"
Copy-ApkFile -SourcePath "$tvSrcDir\tv-freedom-x86_64-release.apk" -DestPath "shadowsocks-tv-x86_64-$Release.apk"
Copy-ApkFile -SourcePath "$tvSrcDir\tv-freedom-universal-release.apk" -DestPath "shadowsocks-tv-universal-$Release.apk"

Write-Host ""
Write-Host "Copy operation completed!" -ForegroundColor Green
Write-Host "Check current directory for the copied APK files with '$Release' suffix."