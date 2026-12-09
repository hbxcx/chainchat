# ChainChat uninstall cleanup (Windows): same as python tools\wipe_data.py
# Usage: powershell -ExecutionPolicy Bypass -File uninstall_clean.ps1
$ErrorCopy = $ErrorActionPreference
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
python3 "$here\wipe_data.py"
if ($LASTEXITCODE -ne 0) { python "$here\wipe_data.py" }
$ErrorActionPreference = $ErrorCopy
