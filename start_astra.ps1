$Root = $PSScriptRoot
$Frontend = Join-Path $Root "frontend"

# Use npm from PATH, or fall back to a portable Node install under D:\Tools\Node.
$NodeSetup = ""
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
    $NodeDir = Get-ChildItem "D:\Tools\Node" -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "npm.cmd") } |
        Select-Object -First 1
    if ($NodeDir) {
        $NodeSetup = "`$env:Path = '$($NodeDir.FullName);' + `$env:Path; "
    }
}

Start-Process powershell -ArgumentList '-NoExit','-Command',"Set-Location '$Root'; & '.\.venv\Scripts\Activate.ps1'; python -m uvicorn app.main:app --reload"

Start-Sleep -Seconds 3

Start-Process powershell -ArgumentList '-NoExit','-Command',"${NodeSetup}Set-Location '$Frontend'; npm run dev"

Start-Sleep -Seconds 5

Start-Process "http://localhost:5173"
