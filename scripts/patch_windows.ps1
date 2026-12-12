param(
    [string]$TargetDir = "D:\9HITS"
)

$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$PluginSrc = Join-Path $RepoDir "adblock-plugin"
$ShimRelease = Join-Path $RepoDir "target\release\may-shim.exe"
$ShimBin = Join-Path $RepoDir "bin\may-shim.exe"

if (-not (Test-Path (Join-Path $TargetDir "nhviewer.exe"))) {
    Write-Host "[ERROR] nhviewer.exe tidak ditemukan di $TargetDir" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path $ShimBin)) {
    if (Test-Path $ShimRelease) {
        New-Item -ItemType Directory -Force -Path (Join-Path $RepoDir "bin") | Out-Null
        Copy-Item $ShimRelease $ShimBin -Force
    } elseif (Get-Command cargo -ErrorAction SilentlyContinue) {
        Write-Host "==> Building may-shim.exe..."
        Push-Location $RepoDir
        cargo build --release -p may-shim
        Pop-Location
        New-Item -ItemType Directory -Force -Path (Join-Path $RepoDir "bin") | Out-Null
        Copy-Item $ShimRelease $ShimBin -Force
    } else {
        Write-Host "[ERROR] may-shim.exe belum tersedia dan cargo tidak ditemukan." -ForegroundColor Red
        exit 1
    }
}

$PluginDst = Join-Path $TargetDir "adblock-plugin"
New-Item -ItemType Directory -Force -Path $PluginDst | Out-Null
Copy-Item "$PluginSrc\*" $PluginDst -Recurse -Force

$MayExe = Join-Path $TargetDir "may.exe"
$MayOrig = Join-Path $TargetDir "may.orig.exe"
$ShimHash = (Get-FileHash $ShimBin -Algorithm SHA256).Hash

if (-not (Test-Path $MayOrig)) {
    $CurrentHash = (Get-FileHash $MayExe -Algorithm SHA256).Hash
    if ($CurrentHash -ne $ShimHash) {
        Rename-Item $MayExe "may.orig.exe"
        Write-Host "[OK] Backup may.exe -> may.orig.exe"
    }
} elseif (Test-Path $MayExe) {
    $CurrentHash = (Get-FileHash $MayExe -Algorithm SHA256).Hash
    if ($CurrentHash -ne $ShimHash) {
        # 9Hits self-update replaced may.exe; refresh may.orig.exe safely
        Move-Item $MayExe $MayOrig -Force
        Write-Host "[OK] Refreshed may.orig.exe after 9Hits update"
    }
}

Copy-Item $ShimBin $MayExe -Force
Write-Host "[OK] 9Hits Windows berhasil di-patch di $TargetDir (native may-shim.exe)" -ForegroundColor Green
