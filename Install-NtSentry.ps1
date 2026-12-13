$ErrorActionPreference = 'Stop'
$installExecutable = Join-Path $PSScriptRoot 'ntsentry.exe'
if (-not (Test-Path -LiteralPath $installExecutable)) { throw 'Extract the complete release beside this installer first.' }
$installProcess = Start-Process -FilePath $installExecutable -Verb RunAs -ArgumentList '--install-helper' -WindowStyle Hidden -PassThru
[void]$installProcess.Handle
$installProcess.WaitForExit()
if ($installProcess.ExitCode -ne 0) { throw 'Installation failed or was cancelled. See the installer dialog.' }
Write-Output 'NtSentry V3 installed in Program Files\NtSentry-V3. Launch ntsentry.exe from there or keep using the portable viewer.'
