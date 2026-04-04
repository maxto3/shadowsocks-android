Write-Host "Setting up Rust environment..."
$env:RUSTUP_HOME = "$env:USERPROFILE\.rustup"
$env:CARGO_HOME = "$env:USERPROFILE\.cargo"

# Remove chocolatey cargo from PATH if present
$pathParts = $env:PATH -split ';'
$newPathParts = @()
foreach ($part in $pathParts) {
    if ($part -ne "C:\ProgramData\chocolatey\bin") {
        $newPathParts += $part
    }
}

# Add rustup cargo first
$newPath = "$env:CARGO_HOME\bin;$env:RUSTUP_HOME\toolchains\stable-x86_64-pc-windows-msvc\bin;" + ($newPathParts -join ';')
$env:PATH = $newPath

Write-Host "Updated PATH: cargo and rustc locations"
Get-Command cargo | Select-Object -ExpandProperty Source
Get-Command rustc | Select-Object -ExpandProperty Source
cargo --version
rustc --version

# Set Python command for linker wrapper - use user's Python 3.12 as preferred
$python312Path = "$env:LOCALAPPDATA\Programs\Python\Python312\python.exe"
$python314Path = "$env:LOCALAPPDATA\Programs\Python\Python314\python.exe"

if (Test-Path $python312Path) {
    $env:RUST_ANDROID_GRADLE_PYTHON_COMMAND = $python312Path
    Write-Host "Using Python 3.12 for linker wrapper: $env:RUST_ANDROID_GRADLE_PYTHON_COMMAND"
} elseif (Test-Path $python314Path) {
    $env:RUST_ANDROID_GRADLE_PYTHON_COMMAND = $python314Path
    Write-Host "Using Python 3.14 for linker wrapper: $env:RUST_ANDROID_GRADLE_PYTHON_COMMAND"
} else {
    # Fallback to system Python if available
    Write-Host "Warning: Specified Python versions not found. Falling back to system Python."
    $env:RUST_ANDROID_GRADLE_PYTHON_COMMAND = "python"
}

Write-Host ""
Write-Host "Starting Gradle build for RELEASE..."
& .\gradlew.bat :mobile:assembleRelease @args