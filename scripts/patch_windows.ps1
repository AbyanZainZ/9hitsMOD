param(
    [string]$TargetDir = "",
    [switch]$StopRunning
)

$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$PluginSrc = Join-Path $RepoDir "adblock-plugin"
$ShimSrc = Join-Path $RepoDir "crates\may-shim\src\main.rs"
$ShimRelease = Join-Path $RepoDir "target\release\may-shim.exe"
$ShimBin = Join-Path $RepoDir "bin\may-shim.exe"

# Auto-detect 9Hits Viewer directory when -TargetDir is omitted
if ([string]::IsNullOrWhiteSpace($TargetDir)) {
    $running = Get-Process -Name "nhviewer" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($running -and $running.Path) {
        $TargetDir = Split-Path -Parent $running.Path
    } else {
        $candidates = @(
            "D:\9HITS",
            "C:\9HITS",
            (Join-Path $env:LOCALAPPDATA "9hits"),
            (Join-Path $env:ProgramFiles "9Hits")
        )
        $TargetDir = $candidates | Where-Object { Test-Path (Join-Path $_ "nhviewer.exe") } | Select-Object -First 1
        if (-not $TargetDir) { $TargetDir = "D:\9HITS" }
    }
}

if (-not (Test-Path (Join-Path $TargetDir "nhviewer.exe"))) {
    Write-Host "[ERROR] nhviewer.exe tidak ditemukan di $TargetDir" -ForegroundColor Red
    exit 1
}

$MayExe = Join-Path $TargetDir "may.exe"
$MayOrig = Join-Path $TargetDir "may.orig.exe"

# Ensure bin\may-shim.exe exists and is up to date when cargo is available
$NeedBuild = -not (Test-Path $ShimBin)
if (-not $NeedBuild -and (Test-Path $ShimSrc)) {
    $NeedBuild = ((Get-Item $ShimSrc).LastWriteTimeUtc -gt (Get-Item $ShimBin).LastWriteTimeUtc)
}
if ($NeedBuild) {
    if (Get-Command cargo -ErrorAction SilentlyContinue) {
        Write-Host "==> Building may-shim.exe..."
        Push-Location $RepoDir
        cargo build --release -p may-shim
        $rc = $LASTEXITCODE
        Pop-Location
        if ($rc -ne 0) {
            Write-Host "[ERROR] cargo build may-shim gagal (exit $rc)" -ForegroundColor Red
            exit $rc
        }
        New-Item -ItemType Directory -Force -Path (Join-Path $RepoDir "bin") | Out-Null
        Copy-Item $ShimRelease $ShimBin -Force
    } elseif (-not (Test-Path $ShimBin)) {
        if (Test-Path $ShimRelease) {
            New-Item -ItemType Directory -Force -Path (Join-Path $RepoDir "bin") | Out-Null
            Copy-Item $ShimRelease $ShimBin -Force
        } else {
            Write-Host "[ERROR] may-shim.exe belum tersedia dan cargo tidak ditemukan." -ForegroundColor Red
            exit 1
        }
    }
}

# Check for locked processes inside TargetDir
$TargetNorm = [System.IO.Path]::GetFullPath($TargetDir).TrimEnd('\').ToLowerInvariant()
$RunningInTarget = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
    $_.ExecutablePath -and
    ($_.Name -in @("nhviewer.exe", "may.exe", "may.orig.exe")) -and
    ([System.IO.Path]::GetFullPath((Split-Path -Parent $_.ExecutablePath)).TrimEnd('\').ToLowerInvariant() -eq $TargetNorm)
}
if ($RunningInTarget) {
    if ($StopRunning) {
        Write-Host "==> Menghentikan proses 9Hits di $TargetDir..."
        $RunningInTarget | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Milliseconds 800
    } else {
        Write-Host "[ERROR] 9Hits Viewer / MayBrowser masih berjalan di $TargetDir." -ForegroundColor Red
        Write-Host "        Tutup 9Hits Viewer terlebih dahulu, atau jalankan ulang dengan -StopRunning." -ForegroundColor Yellow
        exit 2
    }
}

# Sync adblock-plugin cleanly (drop _metadata & stale files so Chromium re-indexes rules.json)
$PluginDst = Join-Path $TargetDir "adblock-plugin"
if (Test-Path $PluginDst) {
    Remove-Item $PluginDst -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $PluginDst | Out-Null
Copy-Item "$PluginSrc\*" $PluginDst -Recurse -Force

$ShimHash = (Get-FileHash $ShimBin -Algorithm SHA256).Hash

if (-not (Test-Path $MayOrig)) {
    if (Test-Path $MayExe) {
        $CurrentHash = (Get-FileHash $MayExe -Algorithm SHA256).Hash
        if ($CurrentHash -ne $ShimHash) {
            Rename-Item $MayExe "may.orig.exe"
            Write-Host "[OK] Backup may.exe -> may.orig.exe"
        }
    }
} elseif (Test-Path $MayExe) {
    $CurrentHash = (Get-FileHash $MayExe -Algorithm SHA256).Hash
    if ($CurrentHash -ne $ShimHash) {
        # 9Hits self-update replaced may.exe; refresh may.orig.exe safely
        Move-Item $MayExe $MayOrig -Force
        Write-Host "[OK] Refreshed may.orig.exe after 9Hits update"
    }
}

if (-not (Test-Path $MayOrig)) {
    Write-Host "[ERROR] may.orig.exe tidak ditemukan di $TargetDir" -ForegroundColor Red
    exit 1
}

Copy-Item $ShimBin $MayExe -Force
Write-Host "[OK] 9Hits Windows berhasil di-patch di $TargetDir (native may-shim.exe + adblock-plugin v1.2.0)" -ForegroundColor Green
