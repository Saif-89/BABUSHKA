# Windows wrapper around scripts/tls/generate-pki.sh using an existing local image
# (no image is pulled). Run after `docker compose build babushka-api` (or with -Image).
#
#   .\scripts\tls\generate-pki.ps1
#   .\scripts\tls\generate-pki.ps1 -LeavesOnly
#   .\scripts\tls\generate-pki.ps1 -Force
param(
  [switch]$Force,
  [switch]$LeavesOnly,
  [string]$Image = "tp6-babushka-api:latest"
)

$ErrorActionPreference = "Stop"
$repo = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$scriptArgs = @("run", "--rm", "-v", "${repo}:/work", "-w", "/work", "--entrypoint", "sh", $Image, "scripts/tls/generate-pki.sh")
if ($Force) { $scriptArgs += "--force" }
if ($LeavesOnly) { $scriptArgs += "--leaves-only" }
& docker @scriptArgs
exit $LASTEXITCODE
