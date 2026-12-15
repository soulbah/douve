$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'install.ps1'
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -ne 0) { throw "Installer parse failed: $parseErrors" }
foreach ($function in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    Invoke-Expression $function.Extent.Text
}

function Assert-Fails {
    param([scriptblock]$Action, [string]$Message)
    $failed = $false
    try { & $Action }
    catch { $failed = $true }
    if (-not $failed) { throw $Message }
}

$dir = Join-Path ([System.IO.Path]::GetTempPath()) ('douve-install-test-' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($dir)
try {
    $name = 'douve_2026.1215.1_windows_amd64.zip'
    $archive = Join-Path $dir $name
    $checksums = Join-Path $dir 'SHA256SUMS'
    $zip = [System.IO.Compression.ZipFile]::Open($archive, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($entryName in @('douve.exe', '../outside')) {
            $entry = $zip.CreateEntry($entryName)
            $writer = New-Object System.IO.StreamWriter($entry.Open())
            try { $writer.Write('synthetic binary') }
            finally { $writer.Dispose() }
        }
    }
    finally { $zip.Dispose() }
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
    [System.IO.File]::WriteAllText($checksums, "$hash  $name`n")
    Test-ArchiveChecksum $archive $checksums $name
    $binary = Join-Path $dir 'binary'
    Expand-VerifiedBinary $archive $binary
    if ([System.IO.File]::ReadAllText($binary) -cne 'synthetic binary') { throw 'Incorrect binary extracted' }
    if ([System.IO.File]::Exists((Join-Path $dir 'outside'))) { throw 'Archive path escaped extraction' }

    [System.IO.File]::WriteAllText($checksums, ('0' * 64) + "  $name`n")
    Assert-Fails { Test-ArchiveChecksum $archive $checksums $name } 'Checksum mismatch accepted'
    [System.IO.File]::WriteAllText($checksums, "$hash  $name`n$hash  $name`n")
    Assert-Fails { Test-ArchiveChecksum $archive $checksums $name } 'Duplicate checksum accepted'
    [System.IO.File]::WriteAllText($checksums, "$hash  $name`n$hash   $name`n")
    Assert-Fails { Test-ArchiveChecksum $archive $checksums $name } 'Malformed duplicate checksum accepted'
    [System.IO.File]::WriteAllText($checksums, "$hash  other.zip`n")
    Assert-Fails { Test-ArchiveChecksum $archive $checksums $name } 'Missing checksum accepted'

    $duplicate = Join-Path $dir 'duplicate.zip'
    $zip = [System.IO.Compression.ZipFile]::Open($duplicate, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($i in 1..2) {
            $entry = $zip.CreateEntry('douve.exe')
            $writer = New-Object System.IO.StreamWriter($entry.Open())
            try { $writer.Write('synthetic binary') }
            finally { $writer.Dispose() }
        }
    }
    finally { $zip.Dispose() }
    Assert-Fails { Expand-VerifiedBinary $duplicate (Join-Path $dir 'duplicate-binary') } 'Duplicate binary accepted'

    $target = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
        'X64' { 'amd64' }
        'Arm64' { 'arm64' }
        default { throw 'Unsupported test architecture' }
    }
    $releaseName = "douve_2026.1215.1_windows_$target.zip"
    [System.IO.File]::WriteAllText($checksums, "$hash  $releaseName`n")
    $script:fixtureArchive = $archive
    $script:fixtureChecksums = $checksums
    $script:fixtureLatest = Join-Path $dir 'latest.json'
    [System.IO.File]::WriteAllText($script:fixtureLatest, '{"tag_name":"v2026.1215.1"}')
    function Get-ReleaseAsset {
        param([string]$Url, [string]$Path, [long]$Limit)
        if ($Url -ceq 'https://api.github.com/repos/soulbah/douve/releases/latest') {
            [System.IO.File]::Copy($script:fixtureLatest, $Path)
        } elseif ($Url.EndsWith('/SHA256SUMS')) {
            [System.IO.File]::Copy($script:fixtureChecksums, $Path)
        } elseif ($Url.EndsWith($releaseName)) {
            [System.IO.File]::Copy($script:fixtureArchive, $Path)
        } else {
            throw "Unexpected download: $Url"
        }
    }
    $bodyOffset = $ast.Extent.Text.IndexOf("Add-Type -AssemblyName System.Net.Http")
    if ($bodyOffset -lt 0) { throw 'Installer entry point not found' }
    $body = [scriptblock]::Create($ast.Extent.Text.Substring($bodyOffset))
    $Version = 'v2026.1215.1'
    $InstallDir = Join-Path $dir 'installation'
    [void][System.IO.Directory]::CreateDirectory($InstallDir)
    $installed = Join-Path $InstallDir 'douve.exe'
    [System.IO.File]::WriteAllText($installed, 'existing binary')
    [System.IO.File]::WriteAllText($checksums, ('0' * 64) + "  $releaseName`n")
    Assert-Fails { & $body } 'Installer accepted a checksum mismatch'
    if ([System.IO.File]::ReadAllText($installed) -cne 'existing binary') { throw 'Invalid archive changed the installation' }
    [System.IO.File]::WriteAllText($checksums, "$hash  $releaseName`n")
    & $body
    if ([System.IO.File]::ReadAllText($installed) -cne 'synthetic binary') { throw 'Installation did not replace the binary' }
    $Version = ''
    & $body
    if ([System.IO.File]::ReadAllText($installed) -cne 'synthetic binary') { throw 'Latest release installation failed' }
    $Version = 'v2026.230.1'
    Assert-Fails { & $body } 'Invalid release date accepted'
    Write-Output 'Installer checks passed'
}
finally {
    [System.IO.Directory]::Delete($dir, $true)
}
