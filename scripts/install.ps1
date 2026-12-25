# Verified PowerShell installer for Carrothole CLI (Windows amd64).
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if ($PSVersionTable.PSVersion.Major -lt 6) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

$Repo = if ($env:CARROTHOLE_REPO) { $env:CARROTHOLE_REPO } else { 'zimme/carrothole' }
$Version = $env:CARROTHOLE_VERSION
$BaseUrl = $env:CARROTHOLE_BASE_URL
$InstallDir = if ($env:CARROTHOLE_INSTALL_DIR) {
    $env:CARROTHOLE_INSTALL_DIR.TrimEnd('\', '/')
} elseif ($env:LOCALAPPDATA) {
    Join-Path $env:LOCALAPPDATA 'Programs\carrothole'
} else {
    throw 'LOCALAPPDATA is not set. Set CARROTHOLE_INSTALL_DIR to choose an install directory.'
}
$VerifyAttestation = $env:CARROTHOLE_VERIFY_ATTESTATION

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid repository format: $Repo"
}

if (-not $Version) {
    if ($BaseUrl) {
        throw 'CARROTHOLE_VERSION is required when CARROTHOLE_BASE_URL is set.'
    }
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -UseBasicParsing
    } catch {
        throw "Failed to resolve latest stable release (for prereleases, set CARROTHOLE_VERSION=<tag>): $_"
    }
    if (-not $release.tag_name) {
        throw 'Could not determine latest stable release tag (for prereleases, set CARROTHOLE_VERSION=<tag>).'
    }
    $Version = $release.tag_name.TrimStart('v')
} else {
    $Version = $Version.TrimStart('v')
}

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid version format: $Version"
}

$ArchiveName = 'carrothole-windows-amd64.zip'
$DownloadBase = if ($BaseUrl) {
    $BaseUrl.TrimEnd('/')
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("carrothole-install-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TempDir | Out-Null

try {
    $ZipPath = Join-Path $TempDir $ArchiveName
    $SumsPath = Join-Path $TempDir 'SHA256SUMS'
    $ExtractDir = Join-Path $TempDir 'extract'

    Invoke-WebRequest -Uri "$DownloadBase/$ArchiveName" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$DownloadBase/SHA256SUMS" -OutFile $SumsPath -UseBasicParsing

    $Expected = @()
    foreach ($Line in Get-Content -Path $SumsPath) {
        if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $EntryDigest = $Matches[1].ToLowerInvariant()
            $EntryName = $Matches[2].Trim()
            if ($EntryName -eq $ArchiveName) {
                $Expected += $EntryDigest
            }
        }
    }
    if ($Expected.Count -ne 1) {
        throw "Expected exactly one SHA256SUMS entry for $ArchiveName, found $($Expected.Count)."
    }

    $Actual = (Get-FileHash -Algorithm SHA256 -Path $ZipPath).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected[0]) {
        throw "SHA-256 mismatch for $ArchiveName (expected $($Expected[0]), got $Actual)."
    }

    if ($VerifyAttestation -eq '1') {
        & gh attestation verify $ZipPath --repo $Repo
        if ($LASTEXITCODE -ne 0) {
            throw "GitHub attestation verification failed for $ArchiveName."
        }
    }

    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force
    $SourceExe = Join-Path $ExtractDir 'carrothole.exe'
    if (-not (Test-Path -Path $SourceExe -PathType Leaf)) {
        throw 'Archive is missing carrothole.exe.'
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $TargetExe = Join-Path $InstallDir 'carrothole.exe'
    Copy-Item -Path $SourceExe -Destination $TargetExe -Force
    $SourceController = Join-Path $ExtractDir 'carrothole-controller.exe'
    if (Test-Path -Path $SourceController -PathType Leaf) {
        Copy-Item -Path $SourceController -Destination (Join-Path $InstallDir 'carrothole-controller.exe') -Force
    }

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Entries = if ($UserPath) { $UserPath -split ';' } else { @() }
    if ($Entries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
        Write-Host "Added $InstallDir to your user PATH. Restart your terminal to use carrothole."
    }

    $InstalledVersion = & $TargetExe --version
    if ($LASTEXITCODE -ne 0) {
        throw 'Installed carrothole.exe failed --version check.'
    }
    Write-Host "Installed $InstalledVersion to $TargetExe"
} finally {
    if (Test-Path -Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force
    }
}
