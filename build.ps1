param([ValidateSet('check','test','service-test','security-test','build','release','clippy','fetch')][string]$Task = 'release')
$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
# Git for Windows ships an unrelated link.exe; require the MSVC linker specifically.
$taskLinker = Get-Command link.exe -ErrorAction SilentlyContinue
if (-not $taskLinker -or $taskLinker.Source -notmatch 'Microsoft Visual Studio|MSVC') {
    $taskVsRoots = @(${env:ProgramFiles}, ${env:ProgramFiles(x86)})
    $taskVcVars = foreach ($taskVsRoot in $taskVsRoots) {
        Get-ChildItem -Path (Join-Path $taskVsRoot 'Microsoft Visual Studio\*\*\VC\Auxiliary\Build\vcvars64.bat') -ErrorAction SilentlyContinue
    }
    $taskVcVars = $taskVcVars | Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $taskVcVars) { throw 'Install the Visual Studio C++ build tools and Windows SDK, or run this script from an x64 Native Tools shell.' }
    # vcvars may invoke vswhere by name even when Installer is not on PATH.
    $taskVsInstaller = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer'
    if (Test-Path -LiteralPath (Join-Path $taskVsInstaller 'vswhere.exe')) {
        $env:PATH = $taskVsInstaller + [IO.Path]::PathSeparator + $env:PATH
    }
    $taskBuildEnvironment = & cmd.exe /d /c ('"' + $taskVcVars.FullName + '" >nul && set')
    if ($LASTEXITCODE -ne 0) { throw 'Loading the MSVC build environment failed.' }
    foreach ($taskEnvironmentLine in $taskBuildEnvironment) {
        if ($taskEnvironmentLine -match '^([^=]+)=(.*)$') {
            [Environment]::SetEnvironmentVariable($matches[1],$matches[2],'Process')
        }
    }
}
$taskCargo = Get-Command cargo.exe -ErrorAction SilentlyContinue
if (-not $taskCargo) { $taskCargo = Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' } else { $taskCargo = $taskCargo.Source }
switch ($Task) {
    'security-test' { & $taskCargo test --locked --lib -- --ignored }
    'service-test' { & $taskCargo test --locked --test live_system -- --ignored }
    'fetch' { & $taskCargo fetch --locked }
    'release' {
        # Map local folders (which contain the Windows user name) to neutral
        # names, and record only the PDB file name, so the executable carries
        # no user-profile path.
        $taskCargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
        $taskRustupHome = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
        $env:CARGO_ENCODED_RUSTFLAGS = @(
            "--remap-path-prefix=$taskCargoHome=cargo",
            "--remap-path-prefix=$taskRustupHome=rustup",
            "--remap-path-prefix=$PSScriptRoot=ntsentry",
            '-Clink-arg=/PDBALTPATH:%_PDB%'
        ) -join [char]0x1f
        & $taskCargo build --locked --release
    }
    'clippy' { & $taskCargo clippy --locked --all-targets -- -D warnings }
    default { & $taskCargo $Task --locked }
}
exit $LASTEXITCODE
