$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = 'jrsimog/pactox'
$VersionInput = if ($env:PACTOX_VERSION) { $env:PACTOX_VERSION.Trim() } else { 'latest' }
if ($env:PACTOX_INSTALL_DIR) {
    $InstallDir = $env:PACTOX_INSTALL_DIR
} elseif ($env:LOCALAPPDATA) {
    $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\pactox\bin'
} else {
    throw "LOCALAPPDATA is unset; set PACTOX_INSTALL_DIR explicitly."
}
$NoModifyPath = $env:PACTOX_NO_MODIFY_PATH -eq '1'

if (-not [Environment]::Is64BitOperatingSystem -or $env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {
    throw "Unsupported Windows architecture '$env:PROCESSOR_ARCHITECTURE'. Install from crates.io instead: cargo install pactox"
}

if ($VersionInput -eq 'latest') {
    $VersionTag = 'latest'
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $Normalized = $VersionInput -replace '^v', ''
    $VersionTag = "v$Normalized"
    if ($VersionTag -notmatch '^v\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
        throw "Invalid PACTOX_VERSION '$VersionInput'. Expected 'latest' or semver such as '0.3.0' or 'v0.3.0'."
    }
    $BaseUrl = "https://github.com/$Repo/releases/download/$VersionTag"
}

$Archive = 'pactox-x86_64-pc-windows-msvc.zip'
$TempDir = Join-Path ([IO.Path]::GetTempPath()) ("pactox-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDir -Force | Out-Null

try {
    $ArchivePath = Join-Path $TempDir $Archive
    $SumsPath = Join-Path $TempDir 'SHA256SUMS'

    Write-Host "Downloading $Archive ($VersionTag)..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Archive" -OutFile $ArchivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS" -OutFile $SumsPath

    $ExpectedHash = $null
    foreach ($Line in Get-Content -LiteralPath $SumsPath) {
        if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $Hash = $Matches[1].ToLowerInvariant()
            $FileName = $Matches[2].Trim()
            if ($FileName -eq $Archive) {
                $ExpectedHash = $Hash
                break
            }
        }
    }

    if (-not $ExpectedHash) {
        throw "Checksum entry not found for $Archive in SHA256SUMS."
    }

    $ActualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ArchivePath).Hash.ToLowerInvariant()
    if ($ExpectedHash -ne $ActualHash) {
        throw "SHA-256 verification failed for $Archive (expected $ExpectedHash, got $ActualHash)."
    }

    $ExtractDir = Join-Path $TempDir 'extracted'
    Expand-Archive -LiteralPath $ArchivePath -DestinationPath $ExtractDir -Force

    $ExtractedBin = Join-Path $ExtractDir 'pactox.exe'
    if (-not (Test-Path -LiteralPath $ExtractedBin)) {
        throw "Extracted archive did not contain 'pactox.exe'."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $ExePath = Join-Path $InstallDir 'pactox.exe'
    Copy-Item -LiteralPath $ExtractedBin -Destination $ExePath -Force

    if (-not $NoModifyPath) {
        $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $PathEntries = if ($UserPath) { $UserPath -split ';' | Where-Object { $_ -ne '' } } else { @() }
        $NormalizedTarget = $InstallDir.TrimEnd('\')
        $AlreadyPresent = $false
        foreach ($Entry in $PathEntries) {
            if ($Entry.TrimEnd('\').Equals($NormalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
                $AlreadyPresent = $true
                break
            }
        }
        if (-not $AlreadyPresent) {
            $NewUserPath = (@($PathEntries) + $InstallDir) -join ';'
            [Environment]::SetEnvironmentVariable('Path', $NewUserPath, 'User')
            Write-Host "Added $InstallDir to your user PATH. Restart your terminal to use 'pactox'."
        }
    }

    $InstalledVersion = & $ExePath --version
    Write-Host "Installed $InstalledVersion to $ExePath (SHA-256 verified)."
} finally {
    if (Test-Path -LiteralPath $TempDir) {
        Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
