@echo off
setlocal enabledelayedexpansion
echo Setting up Rust environment...
set RUSTUP_HOME=%USERPROFILE%\.rustup
set CARGO_HOME=%USERPROFILE%\.cargo

:: Remove chocolatey cargo from PATH if present
set NEW_PATH=
for %%p in (%PATH%) do (
    if not "%%p" == "C:\ProgramData\chocolatey\bin" (
        if "!NEW_PATH!" == "" (
            set NEW_PATH=%%p
        ) else (
            set NEW_PATH=!NEW_PATH!;%%p
        )
    )
)

:: Add rustup cargo first
set PATH=%CARGO_HOME%\bin;%RUSTUP_HOME%\toolchains\stable-x86_64-pc-windows-msvc\bin;%NEW_PATH%

echo Updated PATH: cargo and rustc locations
where cargo
where rustc
cargo --version
rustc --version

echo.
echo Starting Gradle build...
call gradlew.bat :mobile:assembleDebug %*
endlocal
