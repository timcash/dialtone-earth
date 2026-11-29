#!/usr/bin/env pwsh
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$distBin = Join-Path $root "dist\dialtone-earth.exe"
$cliDir = Join-Path $root "cli"

if (Test-Path $distBin) {
    & $distBin @args
    exit $LASTEXITCODE
}

Push-Location $cliDir
try {
    & go run ./cmd/dialtone-earth @args
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
