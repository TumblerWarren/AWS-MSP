<#
.SYNOPSIS
  Runs the Ballast console locally with demo drift. No AWS, GitHub or Docker needed.

.DESCRIPTION
  Builds the frontend if needed, starts the backend on http://127.0.0.1:8080 with a throwaway SQLite database,
  and seeds three drift findings. Sign in with the token printed below. Stop it with Ctrl+C.
  Live actions (investigation with Bedrock, restore, pull requests) need the real deployment and are not
  available here. The demo shows detection, evidence, the decision page and the audit trail.
#>
param(
  [int]$Port = 8080,
  [string]$Token = "demo-token"
)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$backend = Join-Path $root "backend"
$frontend = Join-Path $root "frontend"

if (-not (Test-Path (Join-Path $frontend "dist\index.html"))) {
  Write-Host "Building the frontend..."
  Push-Location $frontend
  try { npm ci | Out-Null; npm run build | Out-Null } finally { Pop-Location }
}

Push-Location $backend
try {
  uv sync | Out-Null
  $db = Join-Path ([IO.Path]::GetTempPath()) ("ballast-demo-" + [guid]::NewGuid().ToString("N").Substring(0, 8) + ".db")
  $env:BALLAST_DATABASE_URL = "sqlite:///$($db -replace '\\','/')"
  $env:BALLAST_API_TOKEN = $Token
  $env:BALLAST_DEMO_MODE = "true"
  $env:BALLAST_AWS_MCP_ENABLED = "false"
  $env:BALLAST_GITHUB_REPO = ""
  $env:BALLAST_GITHUB_TOKEN = ""

  $server = Start-Process -FilePath ".\.venv\Scripts\python.exe" -PassThru -NoNewWindow `
    -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "$Port"
  try {
    $ready = $false
    for ($i = 0; $i -lt 60 -and -not $ready; $i++) {
      Start-Sleep -Milliseconds 500
      try { $ready = (Invoke-WebRequest "http://127.0.0.1:$Port/api/auth/session" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { }
    }
    if (-not $ready) { throw "The backend did not start on port $Port." }
    & ".\.venv\Scripts\python.exe" (Join-Path $PSScriptRoot "seed_demo.py") --url "http://127.0.0.1:$Port" --token $Token
    if ($LASTEXITCODE -ne 0) { throw "Seeding failed." }
    Write-Host ""
    Write-Host "Ballast demo is running:  http://127.0.0.1:$Port"
    Write-Host "Sign in with token:   $Token"
    Write-Host "Press Ctrl+C to stop."
    $server.WaitForExit()
  } finally {
    if (-not $server.HasExited) { Stop-Process -Id $server.Id -Force }
    Remove-Item $db -ErrorAction SilentlyContinue
  }
} finally { Pop-Location }
