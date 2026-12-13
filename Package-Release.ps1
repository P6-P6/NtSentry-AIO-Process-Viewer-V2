param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'dist'),
    [string]$ValidationPath
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$packageName = 'NtSentry-V3'
$packageVersion = '3.0.0'
$packageExecutable = Join-Path $PSScriptRoot 'target\release\ntsentry.exe'
if (-not (Test-Path -LiteralPath $packageExecutable -PathType Leaf)) { throw 'Build the release executable first: .\build.ps1 release' }
if ((Get-Item -LiteralPath $packageExecutable).VersionInfo.ProductVersion -ne $packageVersion) { throw 'The executable version does not match this package.' }
$packageCargo = Get-Content -Raw -LiteralPath (Join-Path $PSScriptRoot 'Cargo.toml')
if ($packageCargo -notmatch '(?m)^version = "3\.0\.0"\s*$') { throw 'The source version does not match this package.' }

$packageValidation = [ordered]@{
    version = $packageVersion
    executable_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $packageExecutable).Hash.ToLowerInvariant()
    validation = 'No local validation record supplied; consult the build/test logs.'
}
if ($ValidationPath) {
    $packageRecord = Get-Content -Raw -LiteralPath $ValidationPath | ConvertFrom-Json
    if ($packageRecord.version -ne $packageVersion) { throw 'The validation record has a different version.' }
    if ($packageRecord.executable_sha256 -ne $packageValidation.executable_sha256) { throw 'The validation record does not match the executable hash.' }
    $packageValidation = $packageRecord
}

$packageOutput = [IO.Path]::GetFullPath($OutputDirectory)
$packageDirectory = Join-Path $packageOutput $packageName
$packageArchive = Join-Path $packageOutput ($packageName + '.zip')
foreach ($packageTarget in @($packageDirectory, $packageArchive)) {
    if (Test-Path -LiteralPath $packageTarget) { throw ('Refusing to overwrite an existing release: ' + $packageTarget) }
}
[void](New-Item -ItemType Directory -Path $packageOutput -Force)
[void](New-Item -ItemType Directory -Path $packageDirectory)
$packageSource = Join-Path $packageDirectory 'source'
[void](New-Item -ItemType Directory -Path $packageSource)
$packageSourceItems = @(
    'src', 'tests', 'assets', '.github', '.gitignore',
    'Cargo.toml', 'Cargo.lock', 'build.ps1', 'build.rs',
    'Install-NtSentry.ps1', 'Package-Release.ps1', 'README.md',
    'RELEASE-V3.md', 'SECURITY-DESIGN.md', 'LICENSE'
)
foreach ($packageItem in $packageSourceItems) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $packageItem) -Destination $packageSource -Recurse
}
Copy-Item -LiteralPath $packageExecutable -Destination (Join-Path $packageDirectory 'ntsentry.exe')
foreach ($packageItem in @('Install-NtSentry.ps1', 'README.md', 'RELEASE-V3.md', 'SECURITY-DESIGN.md', 'LICENSE')) {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot $packageItem) -Destination $packageDirectory
}
$packageValidation | ConvertTo-Json -Depth 12 | Set-Content -Encoding UTF8 -LiteralPath (Join-Path $packageDirectory 'VALIDATION.json')
$packageSums = foreach ($packageItem in @('ntsentry.exe', 'Install-NtSentry.ps1', 'VALIDATION.json')) {
    $packageDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $packageDirectory $packageItem)).Hash.ToLowerInvariant()
    "$packageDigest  $packageItem"
}
$packageSums | Set-Content -Encoding ascii -LiteralPath (Join-Path $packageDirectory 'SHA256SUMS.txt')
$packageSourceFiles = @(Get-ChildItem -LiteralPath $packageSource -Recurse -Force -File | Sort-Object FullName)
$packageSourceSums = foreach ($packageFile in $packageSourceFiles) {
    $packageRelative = $packageFile.FullName.Substring($packageSource.Length + 1).Replace('\', '/')
    $packageDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath $packageFile.FullName).Hash.ToLowerInvariant()
    "$packageDigest  source/$packageRelative"
}
$packageSourceSums | Set-Content -Encoding ascii -LiteralPath (Join-Path $packageDirectory 'SOURCE-SHA256SUMS.txt')

$packageFiles = @(Get-ChildItem -LiteralPath $packageDirectory -Recurse -Force -File | Sort-Object FullName)
$packageStream = [IO.File]::Open($packageArchive, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $packageZip = [IO.Compression.ZipArchive]::new($packageStream, [IO.Compression.ZipArchiveMode]::Create, $true)
    try {
        foreach ($packageFile in $packageFiles) {
            $packageRelative = $packageFile.FullName.Substring($packageDirectory.Length + 1).Replace('\', '/')
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($packageZip, $packageFile.FullName, "$packageName/$packageRelative", [IO.Compression.CompressionLevel]::Optimal)
        }
    }
    finally { $packageZip.Dispose() }
}
finally { $packageStream.Dispose() }

# Verify the distributable, including all copied source bytes and the executable.
$packageZip = [IO.Compression.ZipFile]::OpenRead($packageArchive)
try {
    if ($packageZip.Entries.Count -ne $packageFiles.Count) { throw 'Archive entry count does not match the staged files.' }
    foreach ($packageFile in $packageFiles) {
        $packageRelative = $packageFile.FullName.Substring($packageDirectory.Length + 1).Replace('\', '/')
        $packageEntry = $packageZip.GetEntry("$packageName/$packageRelative")
        if (-not $packageEntry -or $packageEntry.Length -ne $packageFile.Length) { throw ('Missing/truncated archive entry: ' + $packageRelative) }
        $packageHash = [Security.Cryptography.SHA256]::Create()
        $packageInput = $packageEntry.Open()
        try { $packageActual = ([BitConverter]::ToString($packageHash.ComputeHash($packageInput))).Replace('-', '').ToLowerInvariant() }
        finally { $packageInput.Dispose(); $packageHash.Dispose() }
        $packageExpected = (Get-FileHash -Algorithm SHA256 -LiteralPath $packageFile.FullName).Hash.ToLowerInvariant()
        if ($packageActual -ne $packageExpected) { throw ('Archive hash mismatch: ' + $packageRelative) }
    }
}
finally { $packageZip.Dispose() }
$packageArchiveDigest = (Get-FileHash -Algorithm SHA256 -LiteralPath $packageArchive).Hash.ToLowerInvariant()
"$packageArchiveDigest  $packageName.zip" | Set-Content -Encoding ascii -LiteralPath ($packageArchive + '.sha256')
[pscustomobject]@{
    Directory = $packageDirectory
    Archive = $packageArchive
    ArchiveBytes = (Get-Item -LiteralPath $packageArchive).Length
    ArchiveSha256 = $packageArchiveDigest
    ExecutableSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $packageExecutable).Hash.ToLowerInvariant()
    VerifiedFiles = $packageFiles.Count
} | ConvertTo-Json
