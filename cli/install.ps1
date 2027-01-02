[CmdletBinding()]
param(
    [string]$Version = $env:REGO_BLOOD_VERSION,
    [string]$InstallDir = $(if ($env:REGO_BLOOD_INSTALL_DIR) { $env:REGO_BLOOD_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "Programs\rego-blood" }),
    [string]$Alias = $env:REGO_BLOOD_ALIAS,
    [string]$FromArchive = "",
    [switch]$Help
)

$ErrorActionPreference = "Stop"
$Repo = "moonrockz/rego.blood"

if ($Help) {
    @"
Install rego-blood and its Wasm runtime engine on Windows from GitHub Releases.

Usage:
  install.ps1 [-Version <tag>] [-InstallDir <path>] [-Alias <name>] [-FromArchive <path>]

Options:
  -Version <tag>       Version to install (e.g. v0.1.0; default: latest release)
  -InstallDir <path>   Install directory (default: %LOCALAPPDATA%\Programs\rego-blood)
  -Alias <name>        Also create an alias .cmd shim (e.g. -Alias rego)
  -FromArchive <path>  Install from a local release .zip archive (offline/test)
  -Help                Show this help
"@
    exit 0
}

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("rego-blood-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    if ($FromArchive) {
        if (-not (Test-Path $FromArchive)) {
            throw "Archive not found: $FromArchive"
        }
        $ArchivePath = (Resolve-Path $FromArchive).Path
    } else {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        if ($arch -ne "X64" -and $arch -ne "Arm64") {
            throw "Unsupported Windows architecture: $arch"
        }
        if (-not $Version) {
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
            $Version = $release.tag_name
            if (-not $Version) {
                throw "Could not determine latest release tag from GitHub"
            }
        }
        if (-not $Version.StartsWith("v")) {
            $Version = "v$Version"
        }
        $Asset = "rego-blood-$Version-windows-x86_64.zip"
        $BaseUrl = "https://github.com/$Repo/releases/download/$Version"
        $ArchivePath = Join-Path $TempDir $Asset
        $SumsPath = Join-Path $TempDir "SHA256SUMS.txt"

        Write-Host "Downloading $Asset..."
        Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $ArchivePath
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

        $Expected = $null
        foreach ($line in Get-Content $SumsPath) {
            $parts = $line.Trim() -split '\s+'
            if ($parts.Length -ge 2 -and ($parts[1] -eq $Asset -or $parts[1] -eq "*$Asset")) {
                $Expected = $parts[0].ToLowerInvariant()
                break
            }
        }
        if (-not $Expected) {
            throw "Checksum entry for $Asset not found in SHA256SUMS.txt"
        }
        $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "SHA-256 mismatch for $Asset (expected $Expected, got $Actual)"
        }
    }

    $ExtractDir = Join-Path $TempDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $BinSrc = Get-ChildItem -Path $ExtractDir -Recurse -Filter "rego-blood.exe" | Select-Object -First 1
    $EngineSrc = Get-ChildItem -Path $ExtractDir -Recurse -Filter "engine.wasm" | Select-Object -First 1
    if (-not $BinSrc) { throw "rego-blood.exe not found in archive" }
    if (-not $EngineSrc) { throw "engine.wasm not found in archive" }

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    $BinDst = Join-Path $InstallDir "rego-blood.exe"
    $EngineDst = Join-Path $InstallDir "engine.wasm"
    Copy-Item -Path $BinSrc.FullName -Destination $BinDst -Force
    Copy-Item -Path $EngineSrc.FullName -Destination $EngineDst -Force

    Write-Host "Installed rego-blood to $BinDst"
    Write-Host "Installed Wasm runtime engine to $EngineDst"

    if ($Alias) {
        & $BinDst alias $Alias --dir $InstallDir
        if ($LASTEXITCODE -ne 0) { throw "Failed to create alias '$Alias'" }
    }

    & $BinDst --version
    if ($LASTEXITCODE -ne 0) { throw "Installed binary verification failed" }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $Entries = if ($UserPath) { $UserPath -split ';' | Where-Object { $_ -ne "" } } else { @() }
    if (-not ($Entries | Where-Object { $_.TrimEnd('\') -ieq $InstallDir.TrimEnd('\') })) {
        $NewPath = ($Entries + $InstallDir) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host ""
        Write-Host "Added $InstallDir to your user PATH. Open a new terminal to run rego-blood."
    }
} finally {
    Remove-Item -Path $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
