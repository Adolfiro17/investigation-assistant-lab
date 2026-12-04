# One command to run the AI Security Investigation Assistant Lab (Windows).
#   .\start.ps1              run every attack in both modes
#   .\start.ps1 run 4        run one module
#   .\start.ps1 test         run the test suite
param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $Rest)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
if (-not (Test-Path .venv)) { python -m venv .venv }
. .\.venv\Scripts\Activate.ps1
pip install -q -r requirements.txt
$cmd = if ($Rest.Count -gt 0) { $Rest[0] } else { "matrix" }
$more = if ($Rest.Count -gt 1) { $Rest[1..($Rest.Count - 1)] } else { @() }
if ($cmd -eq "test") { python -m pytest -q }
elseif ($cmd -eq "site") { python -m http.server 8000 --directory docs }
else { python -m inv.cli $cmd @more }
