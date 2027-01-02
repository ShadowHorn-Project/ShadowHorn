# ShadowHorn CLI one-line installer for Windows (PowerShell).
# Usage: irm https://raw.githubusercontent.com/ShadowHorn-Project/ShadowHorn/main/scripts/install.ps1 | iex
$ErrorActionPreference = "Stop"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
} catch {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
}

$Repo = "ShadowHorn-Project/ShadowHorn"
$Version = $env:SHADOWHORN_VERSION

$Arch = switch ($env:PROCESSOR_ARCHITECTURE) {
    "AMD64" { "amd64" }
    "ARM64" { "arm64" }
    default { throw "Unsupported Windows architecture: $($env:PROCESSOR_ARCHITECTURE)" }
}

if (-not $Version) {
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "ShadowHorn-Installer" }
    $Version = $Release.tag_name
}

if (-not $Version) {
    throw "Could not determine latest ShadowHorn release version."
}

if ($Version -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+([.-][A-Za-z0-9.-]+)?$') {
    throw "Invalid ShadowHorn release version: '$Version' (expected vX.Y.Z)."
}

$Archive = "shadowhorn_${Version}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("shadowhorn-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
    $ExtractDir = Join-Path $TmpDir "extract"

    Write-Host "Downloading ShadowHorn CLI $Version (windows/$Arch)..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedLine = Get-Content $ChecksumsPath | Where-Object { $_ -match "^[0-9a-fA-F]{64}\s+$([regex]::Escape($Archive))$" } | Select-Object -First 1
    if (-not $ExpectedLine) {
        throw "Missing or invalid SHA-256 checksum entry for $Archive in checksums.txt; aborting installation."
    }

    $ExpectedSha = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
    $ActualSha = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 checksum mismatch for $Archive!"
    }

    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    $ExtractedBin = Join-Path $ExtractDir "shadowhorn.exe"
    if (-not (Test-Path -Path $ExtractedBin -PathType Leaf)) {
        throw "Expected shadowhorn.exe not found inside $Archive."
    }

    $InstallDir = if ($env:SHADOWHORN_INSTALL_DIR) { $env:SHADOWHORN_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "ShadowHorn\bin" }
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null

    Copy-Item -Path $ExtractedBin -Destination (Join-Path $InstallDir "shadowhorn.exe") -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathEntries = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($PathEntries -notcontains $InstallDir) {
        $NewUserPath = ($PathEntries + $InstallDir) -join ";"
        [Environment]::SetEnvironmentVariable("Path", $NewUserPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your user PATH."
    }

    Write-Host ""
    Write-Host "Installed shadowhorn $Version to $InstallDir\shadowhorn.exe"
    Write-Host "Next step: run 'shadowhorn' to complete one-time setup and launch!"
}
finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
