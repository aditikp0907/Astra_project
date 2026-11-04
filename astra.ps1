<#
.SYNOPSIS
    One command for every routine ASTRA task.

.DESCRIPTION
    .\astra.ps1 setup      Create the Python venv and install backend + frontend dependencies
    .\astra.ps1 start      Start backend (8000) and frontend (5173), wait until healthy, open the browser
    .\astra.ps1 stop       Stop the backend and frontend
    .\astra.ps1 status     Show whether the backend and frontend are running
    .\astra.ps1 test       Run the backend test suites
    .\astra.ps1 check      Full quality gate: tests, security scans, lint, type-check and build
    .\astra.ps1 research   Re-run the research evaluation (add -Rebuild to rebuild datasets first)
    .\astra.ps1 refresh    Ask the running backend to refresh threat intelligence now

.EXAMPLE
    .\astra.ps1 start
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("setup", "start", "stop", "status", "test", "check", "research", "refresh", "help")]
    [string]$Command = "help",

    [switch]$Rebuild,
    [switch]$NoBrowser
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$Frontend = Join-Path $Root "frontend"
$Python = Join-Path $Root ".venv\Scripts\python.exe"
$Logs = Join-Path $Root "logs"
$BackendUrl = "http://127.0.0.1:8000"
$FrontendUrl = "http://localhost:5173"
# Checked on the IPv4 address the frontend listens on.
$FrontendCheckUrl = "http://127.0.0.1:5173"

function Write-Step($Text) { Write-Host "==> $Text" -ForegroundColor Cyan }
function Write-Ok($Text) { Write-Host "    [ok]   $Text" -ForegroundColor Green }
function Write-Fail($Text) { Write-Host "    [fail] $Text" -ForegroundColor Red }

function Use-Node {
    # npm from PATH, or a portable Node install under D:\Tools\Node.
    if (Get-Command npm.cmd -ErrorAction SilentlyContinue) { return }
    $nodeDir = Get-ChildItem "D:\Tools\Node" -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "npm.cmd") } |
        Select-Object -First 1
    if (-not $nodeDir) {
        throw "Node.js was not found. Install Node 20+ or place it under D:\Tools\Node."
    }
    $env:Path = "$($nodeDir.FullName);$env:Path"
}

function Assert-Venv {
    if (-not (Test-Path $Python)) {
        throw "Python environment not found. Run: .\astra.ps1 setup"
    }
}

function Test-Url($Url) {
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 3
        return $response.StatusCode -eq 200
    } catch {
        return $false
    }
}

function Wait-Url($Url, $Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (Test-Url $Url) { return $true }
        Start-Sleep -Milliseconds 700
    }
    return $false
}

function Get-PortProcessIds($Port) {
    Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty OwningProcess -Unique |
        Where-Object { $_ -gt 0 }
}

function Invoke-Native {
    # Run a native command and return $true when it exits with code 0.
    param([string]$File, [string[]]$Arguments, [string]$WorkDir = $Root)
    Push-Location $WorkDir
    # Windows PowerShell turns any stderr line (e.g. a bandit warning) into a
    # terminating error under "Stop"; the exit code is what decides success.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        # Out-Host keeps the command's output out of this function's return value.
        & $File @Arguments 2>&1 | ForEach-Object { "$_" } | Out-Host
        return ($LASTEXITCODE -eq 0)
    } finally {
        $ErrorActionPreference = $previous
        Pop-Location
    }
}

function Invoke-Setup {
    Write-Step "Python environment"
    if (-not (Test-Path $Python)) {
        $py = Get-Command py.exe -ErrorAction SilentlyContinue
        if ($py) { & py.exe -3 -m venv (Join-Path $Root ".venv") }
        else { & python -m venv (Join-Path $Root ".venv") }
    }
    & $Python -m pip install --quiet --upgrade pip
    & $Python -m pip install --quiet -r (Join-Path $Root "requirements.txt")
    if ($LASTEXITCODE -ne 0) { throw "pip install failed." }
    Write-Ok "backend dependencies installed"

    Write-Step "Frontend dependencies"
    Use-Node
    if (-not (Invoke-Native "npm.cmd" @("ci", "--no-fund", "--no-audit") $Frontend)) {
        throw "npm ci failed."
    }
    Write-Ok "frontend dependencies installed"

    $envFile = Join-Path $Root ".env"
    if (-not (Test-Path $envFile)) {
        Write-Host ""
        Write-Host "Optional: create .env with ANTHROPIC_API_KEY=... to enable AI report extraction." -ForegroundColor Yellow
    }
}

function Invoke-Start {
    Assert-Venv
    Use-Node
    New-Item -ItemType Directory -Force $Logs | Out-Null

    Write-Step "Backend"
    if (Test-Url "$BackendUrl/api/health") {
        Write-Ok "already running on $BackendUrl"
    } else {
        Start-Process -FilePath $Python -WorkingDirectory $Root -WindowStyle Minimized `
            -ArgumentList "-m", "uvicorn", "app.main:app", "--reload", "--host", "127.0.0.1", "--port", "8000"
        if (-not (Wait-Url "$BackendUrl/api/health" 60)) {
            throw "Backend did not become healthy within 60 s. Check the backend window and logs\astra.log."
        }
        Write-Ok "healthy on $BackendUrl"
    }

    Write-Step "Frontend"
    if (Test-Url $FrontendCheckUrl) {
        Write-Ok "already running on $FrontendUrl"
    } else {
        # Vite is started with Node directly, on the IPv4 address: through
        # npm.cmd it could hang in its minimized window, and on "localhost"
        # it may listen on IPv6 only, which the health check cannot reach.
        $node = (Get-Command node.exe).Source
        $vite = Join-Path $Frontend "node_modules\vite\bin\vite.js"
        if (-not (Test-Path $vite)) {
            throw "Frontend dependencies are missing. Run: .\astra.ps1 setup"
        }
        Start-Process -FilePath $node -WorkingDirectory $Frontend -WindowStyle Minimized `
            -ArgumentList "`"$vite`"", "--host", "127.0.0.1", "--port", "5173", "--strictPort"
        # The first start after an update prepares libraries and can be slow.
        if (-not (Wait-Url $FrontendCheckUrl 120)) {
            throw "Frontend did not start within 120 s. Check the frontend window."
        }
        Write-Ok "serving on $FrontendUrl"
    }

    if (-not $NoBrowser) { Start-Process $FrontendUrl }
    Write-Host ""
    Write-Host "ASTRA is running. Stop it with: .\astra.ps1 stop" -ForegroundColor Green
}

function Invoke-Stop {
    foreach ($entry in @(@{ Name = "backend"; Port = 8000 }, @{ Name = "frontend"; Port = 5173 })) {
        $ids = @(Get-PortProcessIds $entry.Port)
        if ($ids.Count -eq 0) {
            Write-Ok "$($entry.Name) not running"
            continue
        }
        foreach ($id in $ids) {
            # uvicorn --reload and npm spawn child processes; stop the whole tree.
            & taskkill.exe /PID $id /T /F | Out-Null
        }
        Write-Ok "$($entry.Name) stopped"
    }
}

function Invoke-Status {
    if (Test-Url "$BackendUrl/api/health") { Write-Ok "backend  $BackendUrl" } else { Write-Fail "backend  not running" }
    if (Test-Url $FrontendCheckUrl) { Write-Ok "frontend $FrontendUrl" } else { Write-Fail "frontend not running" }
}

function Invoke-Tests {
    Assert-Venv
    $env:PYTHONPATH = $Root
    $env:PYTHONIOENCODING = "utf-8"
    $results = [ordered]@{}
    $results["pytest"] = Invoke-Native $Python @("-m", "pytest", "tests", "-q")
    $results["AI extraction tests"] = Invoke-Native $Python @("test_ai_extractor.py")
    return $results
}

function Write-Summary($Results) {
    Write-Host ""
    Write-Step "Summary"
    $failed = 0
    foreach ($name in $Results.Keys) {
        if ($Results[$name]) { Write-Ok $name } else { Write-Fail $name; $failed++ }
    }
    if ($failed -gt 0) {
        Write-Host ""
        Write-Host "$failed check(s) failed." -ForegroundColor Red
        exit 1
    }
    Write-Host ""
    Write-Host "All checks passed." -ForegroundColor Green
}

function Invoke-Check {
    $results = Invoke-Tests

    Write-Step "Security scans"
    $results["bandit (static analysis)"] = Invoke-Native $Python @("-m", "bandit", "-q", "-r", "app", "astra_mcp")
    $results["pip-audit (Python dependencies)"] = Invoke-Native $Python @("-m", "pip_audit", "-r", "requirements.txt", "--progress-spinner", "off")

    Write-Step "Frontend"
    Use-Node
    $results["npm audit (frontend dependencies)"] = Invoke-Native "npm.cmd" @("audit", "--audit-level=moderate") $Frontend
    $results["eslint"] = Invoke-Native "npm.cmd" @("run", "lint") $Frontend
    $results["type-check and production build"] = Invoke-Native "npm.cmd" @("run", "build") $Frontend

    Write-Summary $results
}

function Invoke-Research {
    Assert-Venv
    $env:PYTHONPATH = $Root
    $env:PYTHONIOENCODING = "utf-8"
    if ($Rebuild) {
        Write-Step "Building datasets (downloads public NVD / EPSS / KEV data; takes a while)"
        foreach ($set in @(@("2023-04-01", "2017", "2022"), @("2024-01-01", "2017", "2023"))) {
            if (-not (Invoke-Native $Python @("research/build_dataset.py", "--t0", $set[0], "--start", $set[1], "--end", $set[2]))) {
                throw "Dataset build failed for T0 $($set[0])."
            }
        }
    }
    Write-Step "Calibrating thresholds"
    if (-not (Invoke-Native $Python @("research/calibrate_thresholds.py"))) { throw "Calibration failed." }
    Write-Step "Evaluating"
    if (-not (Invoke-Native $Python @("research/evaluate.py"))) { throw "Evaluation failed." }
    Write-Step "Evaluating decision integrity (RQ6)"
    if (-not (Invoke-Native $Python @("research/evaluate_decision_integrity.py"))) { throw "Decision integrity evaluation failed." }
    Write-Ok "results written to research\results"
}

function Invoke-Refresh {
    if (-not (Test-Url "$BackendUrl/api/health")) {
        throw "Backend is not running. Start it with: .\astra.ps1 start"
    }
    $response = Invoke-RestMethod -Method Post -Uri "$BackendUrl/api/intelligence/refresh"
    Write-Ok "refresh $($response.status)"
    Write-Step "Waiting for the refresh to finish (NVD is rate-limited)"
    do {
        Start-Sleep -Seconds 3
        $status = Invoke-RestMethod -Uri "$BackendUrl/api/intelligence/status"
    } while ($status.running)
    $result = $status.last_result
    Write-Ok "checked $($result.checked), re-prioritised $($result.changed), failed $($result.failed), without CVE $($result.skipped_no_cve)"
}

try {
    switch ($Command) {
        "setup"    { Invoke-Setup }
        "start"    { Invoke-Start }
        "stop"     { Invoke-Stop }
        "status"   { Invoke-Status }
        "test"     { Write-Summary (Invoke-Tests) }
        "check"    { Invoke-Check }
        "research" { Invoke-Research }
        "refresh"  { Invoke-Refresh }
        default    { Get-Help $PSCommandPath -Detailed | Out-Host }
    }
} catch {
    Write-Fail $_.Exception.Message
    exit 1
}
