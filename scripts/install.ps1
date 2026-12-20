# Verified PowerShell installer for Bunny Hole CLI (Windows amd64).
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = if ($env:BUNNY_HOLE_REPO) { $env:BUNNY_HOLE_REPO } else { 'zimme/bunny-hole' }
$Version = $env:BUNNY_HOLE_VERSION
$BaseUrl = $env:BUNNY_HOLE_BASE_URL
$InstallDir = if ($env:BUNNY_HOLE_INSTALL_DIR) {
    $env:BUNNY_HOLE_INSTALL_DIR
} else {
    Join-Path $env:LOCALAPPDATA 'Programs\bunny-hole'
}
$VerifyAttestation = $env:BUNNY_HOLE_VERIFY_ATTESTATION

if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "Invalid repository format: $Repo"
}

if (-not $Version) {
    if ($BaseUrl) {
        throw 'BUNNY_HOLE_VERSION is required when BUNNY_HOLE_BASE_URL is set.'
    }
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -UseBasicParsing
    if (-not $release.tag_name) {
        throw 'Could not determine latest release tag.'
    }
    $Version = $release.tag_name.TrimStart('v')
} else {
    $Version = $Version.TrimStart('v')
}

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$') {
    throw "Invalid version format: $Version"
}

$ArchiveName = 'bunny-hole-windows-amd64.zip'
$DownloadBase = if ($BaseUrl) {
    $BaseUrl.TrimEnd('/')
} else {
    "https://github.com/$Repo/releases/download/$Version"
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("bunny-hole-install-" + [Guid]::NewGuid().ToString('N'))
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
    $SourceExe = Join-Path $ExtractDir 'bunny-hole.exe'
    if (-not (Test-Path -Path $SourceExe -PathType Leaf)) {
        throw 'Archive is missing bunny-hole.exe.'
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $TargetExe = Join-Path $InstallDir 'bunny-hole.exe'
    Copy-Item -Path $SourceExe -Destination $TargetExe -Force

    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    $Entries = if ($UserPath) { $UserPath -split ';' } else { @() }
    if ($Entries -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable('Path', $NewPath, 'User')
        Write-Host "Added $InstallDir to your user PATH. Restart your terminal to use bunny-hole."
    }

    $InstalledVersion = & $TargetExe --version
    if ($LASTEXITCODE -ne 0) {
        throw 'Installed bunny-hole.exe failed --version check.'
    }
    Write-Host "Installed $InstalledVersion to $TargetExe"
} finally {
    if (Test-Path -Path $TempDir) {
        Remove-Item -Path $TempDir -Recurse -Force
    }
}
