[CmdletBinding()]
param(
    [string]$Version,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Programs\Douve')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Copy-BoundedStream {
    param([System.IO.Stream]$Source, [System.IO.Stream]$Destination, [long]$Limit, [System.Threading.CancellationToken]$Token)
    $buffer = New-Object byte[] 65536
    [long]$total = 0
    while (($count = $Source.ReadAsync($buffer, 0, $buffer.Length, $Token).GetAwaiter().GetResult()) -gt 0) {
        $total += $count
        if ($total -gt $Limit) { throw 'Download or archive exceeds size limit' }
        $Destination.Write($buffer, 0, $count)
    }
}

function Get-ReleaseAsset {
    param([string]$Url, [string]$Path, [long]$Limit)
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect = $false
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.DefaultRequestHeaders.UserAgent.ParseAdd('douve-installer')
    $timeout = New-Object System.Threading.CancellationTokenSource
    $timeout.CancelAfter([TimeSpan]::FromSeconds(120))
    try {
        for ($i = 0; $i -lt 10; $i++) {
            $uri = [Uri]$Url
            if ($uri.Scheme -cne 'https' -or -not $uri.IsAbsoluteUri -or $uri.UserInfo) {
                throw 'Invalid release download URL'
            }
            $response = $client.GetAsync($uri, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $timeout.Token).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -ge 300 -and [int]$response.StatusCode -lt 400) {
                    if ($null -eq $response.Headers.Location) { throw 'Invalid release redirect' }
                    $Url = ([Uri]::new($uri, $response.Headers.Location)).AbsoluteUri
                    continue
                }
                $response.EnsureSuccessStatusCode() | Out-Null
                if ($null -ne $response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -gt $Limit) {
                    throw 'Download exceeds size limit'
                }
                $source = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                try {
                    $destination = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew)
                    try { Copy-BoundedStream $source $destination $Limit $timeout.Token }
                    finally { $destination.Dispose() }
                }
                finally { $source.Dispose() }
                return
            }
            finally { $response.Dispose() }
        }
        throw 'Too many release redirects'
    }
    finally {
        $timeout.Dispose()
        $client.Dispose()
        $handler.Dispose()
    }
}

function Test-ArchiveChecksum {
    param([string]$Archive, [string]$Checksums, [string]$Name)
    $pattern = '^([0-9a-fA-F]{64})  ' + [regex]::Escape($Name) + '$'
    $namePattern = '(^|[ \t])\*?' + [regex]::Escape($Name) + '$'
    $matchingLines = @([System.IO.File]::ReadAllLines($Checksums) | Where-Object { $_ -cmatch $namePattern })
    if ($matchingLines.Count -ne 1 -or $matchingLines[0] -cnotmatch $pattern) {
        throw 'Missing or duplicate archive checksum'
    }
    $expected = $Matches[1]
    $actual = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash
    if (-not [string]::Equals($expected, $actual, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Archive checksum mismatch'
    }
}

function Expand-VerifiedBinary {
    param([string]$Archive, [string]$Destination)
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $entries = @($zip.Entries | Where-Object { $_.FullName -ceq 'douve.exe' })
        if ($zip.Entries.Count -gt 10000 -or $entries.Count -ne 1 -or $entries[0].Length -le 0 -or $entries[0].Length -gt 134217728) {
            throw 'Invalid binary entry'
        }
        $source = $entries[0].Open()
        try {
            $destinationStream = [System.IO.File]::Open($Destination, [System.IO.FileMode]::CreateNew)
            try {
                Copy-BoundedStream $source $destinationStream 134217728 ([System.Threading.CancellationToken]::None)
                if ($destinationStream.Length -ne $entries[0].Length) { throw 'Invalid binary size' }
            }
            finally { $destinationStream.Dispose() }
        }
        finally { $source.Dispose() }
    }
    finally { $zip.Dispose() }
}

Add-Type -AssemblyName System.Net.Http
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$architecture = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
switch ($architecture) {
    'X64' { $target = 'amd64' }
    'Arm64' { $target = 'arm64' }
    default { throw "Unsupported Windows architecture: $architecture" }
}
if ([string]::IsNullOrWhiteSpace($InstallDir)) { throw 'An installation directory is required' }

$temporary = Join-Path ([System.IO.Path]::GetTempPath()) ('douve-install-' + [guid]::NewGuid().ToString('N'))
$staged = $null
[void][System.IO.Directory]::CreateDirectory($temporary)
try {
    $release = 'https://github.com/soulbah/douve/releases'
    if ([string]::IsNullOrEmpty($Version)) {
        $latest = Join-Path $temporary 'latest.json'
        Get-ReleaseAsset 'https://api.github.com/repos/soulbah/douve/releases/latest' $latest 65536
        $Version = (Get-Content -LiteralPath $latest -Raw | ConvertFrom-Json).tag_name
    }
    if ($Version -cnotmatch '^v([1-9][0-9]{3})\.(1[0-2]|[1-9])(0[1-9]|[12][0-9]|3[01])\.([1-9][0-9]*)$') {
        throw 'Invalid release version'
    }
    try { [void][datetime]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) }
    catch [System.ArgumentOutOfRangeException] { throw 'Invalid release date' }
    $name = "douve_$($Version.Substring(1))_windows_$target.zip"
    $archive = Join-Path $temporary $name
    $checksums = Join-Path $temporary 'SHA256SUMS'
    Get-ReleaseAsset "$release/download/$Version/SHA256SUMS" $checksums 65536
    Get-ReleaseAsset "$release/download/$Version/$name" $archive 134217728
    Test-ArchiveChecksum $archive $checksums $name
    [void][System.IO.Directory]::CreateDirectory($InstallDir)
    $destination = Join-Path $InstallDir 'douve.exe'
    $staged = Join-Path $InstallDir ('.douve-' + [guid]::NewGuid().ToString('N'))
    Expand-VerifiedBinary $archive $staged
    if ([System.IO.File]::Exists($destination)) {
        [System.IO.File]::Replace($staged, $destination, [System.Management.Automation.Language.NullString]::Value)
    } else {
        [System.IO.File]::Move($staged, $destination)
    }
    $staged = $null
    Write-Output "Douve installed at $destination. Add $InstallDir to your user PATH to run it by name."
}
finally {
    if ($staged -and [System.IO.File]::Exists($staged)) { [System.IO.File]::Delete($staged) }
    if ([System.IO.Directory]::Exists($temporary)) { [System.IO.Directory]::Delete($temporary, $true) }
}
