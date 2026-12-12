$ErrorActionPreference = "Stop"
$RepoDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$BinDir = Join-Path $RepoDir "bin"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null

# Reuse local binaries from sibling TunnelBridgeV1 if available
$SiblingBin = "D:\ProjectABYAN\TunnelBridgeV1\bin"
foreach ($exe in @("xray.exe", "wireproxy.exe")) {
    $dst = Join-Path $BinDir $exe
    if (-not (Test-Path $dst)) {
        $src = Join-Path $SiblingBin $exe
        if (Test-Path $src) {
            Copy-Item $src $dst -Force
            Write-Host "[OK] Copied $exe from TunnelBridgeV1\bin"
        }
    }
}

if (-not (Test-Path (Join-Path $BinDir "xray.exe"))) {
    Write-Host "==> Downloading Xray-windows-64.zip..."
    $rel = Invoke-RestMethod "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
    $asset = $rel.assets | Where-Object { $_.name -eq "Xray-windows-64.zip" } | Select-Object -First 1
    if ($asset) {
        $zip = Join-Path $env:TEMP "xray-win64.zip"
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $zip
        Expand-Archive -Path $zip -DestinationPath $env:TEMP\xray_ext -Force
        Copy-Item "$env:TEMP\xray_ext\xray.exe" (Join-Path $BinDir "xray.exe") -Force
        Remove-Item $zip, "$env:TEMP\xray_ext" -Recurse -Force
    }
}

if (-not (Test-Path (Join-Path $BinDir "wireproxy.exe"))) {
    Write-Host "==> Downloading wireproxy_windows_amd64.tar.gz..."
    $rel = Invoke-RestMethod "https://api.github.com/repos/whyvl/wireproxy/releases/latest"
    $asset = $rel.assets | Where-Object { $_.name -match "wireproxy_windows_amd64\.(zip|tar\.gz)$" } | Select-Object -First 1
    if ($asset) {
        $arc = Join-Path $env:TEMP $asset.name
        Invoke-WebRequest -Uri $asset.browser_download_url -OutFile $arc
        if ($arc.EndsWith(".zip")) {
            Expand-Archive -Path $arc -DestinationPath $env:TEMP\wp_ext -Force
        } else {
            New-Item -ItemType Directory -Force -Path "$env:TEMP\wp_ext" | Out-Null
            tar -xzf $arc -C "$env:TEMP\wp_ext"
        }
        Copy-Item "$env:TEMP\wp_ext\wireproxy.exe" (Join-Path $BinDir "wireproxy.exe") -Force
        Remove-Item $arc, "$env:TEMP\wp_ext" -Recurse -Force
    }
}

if (Get-Command cargo -ErrorAction SilentlyContinue) {
    Push-Location $RepoDir
    cargo build --release --workspace
    Pop-Location
    Copy-Item (Join-Path $RepoDir "target\release\ninehits-mod.exe") (Join-Path $BinDir "ninehits-mod.exe") -Force
    Copy-Item (Join-Path $RepoDir "target\release\may-shim.exe") (Join-Path $BinDir "may-shim.exe") -Force
    Write-Host "[OK] Built ninehits-mod.exe & may-shim.exe in bin\" -ForegroundColor Green
}
