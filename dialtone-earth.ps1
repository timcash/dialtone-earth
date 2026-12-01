#!/usr/bin/env pwsh
# Self-bootstrapping dialtone.earth CLI (100% Go + TypeScript; zero Node, npm, pnpm, or Wrangler).
# Installs local Go + TypeScript toolchains inside <repo>\.tools\.
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$toolsDir = Join-Path $root ".tools"
$localGo = Join-Path $toolsDir "go\bin\go.exe"
$bin = Join-Path $root "bin\dialtone-earth.exe"
$goVersion = if ($env:DIALTONE_GO_VERSION) { $env:DIALTONE_GO_VERSION } else { "1.24.2" }

if (-not (Test-Path $localGo) -and -not (Get-Command go -ErrorAction SilentlyContinue)) {
    $arch = if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -eq "Arm64") { "arm64" } else { "amd64" }
    $zipName = "go$goVersion.windows-$arch.zip"
    $url = "https://go.dev/dl/$zipName"
    Write-Host "dialtone-earth: bootstrapping Go $goVersion (windows/$arch) into .tools\go\ ..."
    New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null
    $tmpZip = Join-Path $toolsDir "$zipName.tmp"
    Invoke-WebRequest -Uri $url -OutFile $tmpZip -UseBasicParsing
    if (Test-Path (Join-Path $toolsDir "go")) { Remove-Item -Recurse -Force (Join-Path $toolsDir "go") }
    Expand-Archive -Path $tmpZip -DestinationPath $toolsDir -Force
    Remove-Item -Force $tmpZip
}

$env:PATH = "$(Join-Path $toolsDir 'bin');$(Join-Path $toolsDir 'tsgo\lib');$(Join-Path $toolsDir 'go\bin');$env:PATH"
$goBin = if (Test-Path $localGo) {
    $env:GOROOT = Join-Path $toolsDir "go"
    $localGo
} else {
    (Get-Command go).Source
}

$needsBuild = -not (Test-Path $bin)
if (-not $needsBuild) {
    $binTime = (Get-Item $bin).LastWriteTimeUtc
    foreach ($f in (Get-ChildItem -Path $root -Filter "*.go")) {
        if ($f.LastWriteTimeUtc -gt $binTime) {
            $needsBuild = $true
            break
        }
    }
}

if ($needsBuild) {
    New-Item -ItemType Directory -Force -Path (Join-Path $root "bin") | Out-Null
    Push-Location $root
    try {
        & $goBin build -o $bin .
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
}

& $bin @args
exit $LASTEXITCODE
