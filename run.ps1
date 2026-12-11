# Launch the local EVTX Lens web host (loopback only).
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$python = "..\.venv\Scripts\python.exe"
if (-not (Test-Path $python)) { $python = "python" }

Write-Host "Starting EVTX Lens on http://127.0.0.1:8765/ ..."
& $python -m evtxlens serve --host 127.0.0.1 --port 8765 --open
