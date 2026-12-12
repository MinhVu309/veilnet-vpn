# Build the Windows amd64 client. Optionally reuse the official archive offline.
param([string]$WintunZip)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path ([IO.Path]::GetTempPath()) ('veilnet-win-' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    if (-not $WintunZip) {
        $WintunZip = Join-Path $work 'wintun.zip'
        Invoke-WebRequest -UseBasicParsing -Uri 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $WintunZip
    }
    $sha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
    if ((Get-FileHash -LiteralPath $WintunZip -Algorithm SHA256).Hash -ne $sha256) {
        throw 'Unexpected Wintun archive checksum'
    }
    Expand-Archive -LiteralPath $WintunZip -DestinationPath $work
    $out = Join-Path $work 'package'
    New-Item -ItemType Directory -Path $out | Out-Null
    Copy-Item -LiteralPath (Join-Path $work 'wintun\bin\amd64\wintun.dll') -Destination $out
    Copy-Item -LiteralPath (Join-Path $work 'wintun\LICENSE.txt') -Destination (Join-Path $out 'LICENSE-wintun.txt')
    Push-Location -LiteralPath $root
    try {
        $target = go env GOOS GOARCH
        if ($LASTEXITCODE -ne 0 -or ($target -join '/') -ne 'windows/amd64') {
            throw 'Expected GOOS=windows and GOARCH=amd64'
        }
        go build -trimpath -o (Join-Path $out 'veilnet.exe') ./cmd/veilnet
        if ($LASTEXITCODE -ne 0) { throw 'Windows build failed' }
        New-Item -ItemType Directory -Path 'dist' -Force | Out-Null
        Compress-Archive -Path (Join-Path $out '*') -DestinationPath 'dist\veilnet-windows-amd64.zip' -Force
        Get-FileHash -LiteralPath 'dist\veilnet-windows-amd64.zip' -Algorithm SHA256
    } finally {
        Pop-Location
    }
} finally {
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -eq $work -and (Split-Path $resolved -Leaf) -match '^veilnet-win-[0-9a-f-]{36}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
