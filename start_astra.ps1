Set-Location "F:\ASTRA"

Start-Process powershell -ArgumentList '-NoExit','-Command',"Set-Location 'F:\ASTRA'; & '.\.venv\Scripts\Activate.ps1'; python -m uvicorn app.main:app --reload"

Start-Sleep -Seconds 3

Start-Process powershell -ArgumentList '-NoExit','-Command',"Set-Location 'F:\ASTRA\frontend'; npm run dev"

Start-Sleep -Seconds 5

Start-Process "http://localhost:5173"
