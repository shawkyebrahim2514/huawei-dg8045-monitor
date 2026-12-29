$ErrorActionPreference = "Stop"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
Write-Host "Starting DG8045 Router Monitor at http://127.0.0.1:8787 ..." -ForegroundColor Cyan
Start-Process "http://127.0.0.1:8787"
python "$dir\server.py"
