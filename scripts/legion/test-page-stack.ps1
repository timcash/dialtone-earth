# dialtone.earth test page stack on legion (autostarts at logon, hidden).
# Starts, only if not already listening: Test UI dashboard :5174, staging preview :5175,
# origin bridge :8790, and the named tunnel dialtone-earth-test-origin (Workers VPC path, no public hostname).
# Private values are read from private\ and never printed.
$ErrorActionPreference = "Continue"
$root = "C:\Users\timca\agy-jobs\real-test-page"
$repo = "C:\Users\timca\agy-jobs\signin-fix"
$priv = "$root\private"
$logs = "$root\logs"; New-Item -ItemType Directory -Force $logs | Out-Null
$env:PATH = "C:\Users\timca\.local\bin;C:\Program Files\Go\bin;C:\nvm4w\nodejs;C:\Program Files\nodejs;" + $env:PATH
function Listening($port) { [bool](Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) }
function StartHidden($name, $file, $argList, $cwd) {
  Start-Process -WindowStyle Hidden -FilePath $file -ArgumentList $argList -WorkingDirectory $cwd -RedirectStandardOutput "$logs\$name.out.log" -RedirectStandardError "$logs\$name.err.log" | Out-Null
  "$(Get-Date -Format s) started $name" | Add-Content "$logs\stack.log"
}
if (-not (Listening 5174)) { StartHidden "dashboard" "go" @("run",".","dev","--port","5174") $repo }
if (-not (Listening 5175)) { StartHidden "staging-preview" "node" @("registry/scripts/staging-preview-server.mjs") $repo }
if (-not (Listening 8790)) {
  $env:MESH_ORIGIN_TOKEN = [IO.File]::ReadAllText("$priv\origin-token").Trim()
  $env:ORIGIN_BRIDGE_PORT = "8790"; $env:TEST_DASHBOARD_ORIGIN = "http://127.0.0.1:5174"
  StartHidden "bridge" "node" @("registry/scripts/mesh-origin-bridge.mjs") $repo
  Remove-Item Env:\MESH_ORIGIN_TOKEN
}
$tun = Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -match "cloudflared" -and $_.CommandLine -match "tunnel" -and $_.CommandLine -notmatch "--url" }
if (-not $tun) {
  $env:CLOUDFLARED_PATH = "C:\Users\timca\.local\bin\cloudflared.exe"
  StartHidden "tunnel" "cmd.exe" @("/c","npx","wrangler","tunnel","run","e57d7db3-4d85-4519-9b61-1144349a5154") "$repo\registry"
}
