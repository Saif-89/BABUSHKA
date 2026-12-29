# Import the BABUSHKA SOC Lab Root CA into the current user's Trusted Root store.
# This is the per-user store used by Edge/Chrome/Firefox (Windows trust integration)
# and by PowerShell/curl.exe (Schannel). Administrator rights are not required.
#
# Uses certutil -user so the import is non-interactive (X509Store/Import-Certificate
# to the Root store can display a blocking Windows security-warning dialog).
#
#   .\scripts\tls\trust-root-ca.ps1
#
# To remove it later:
#   certutil.exe -user -delstore root <(thumbprint)>
# or:
#   Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*BABUSHKA SOC Lab*' } | Remove-Item
param(
  [string]$CertPath = ""
)

$ErrorActionPreference = "Stop"
if (-not $CertPath) {
  $CertPath = Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path "gateway\certs\root-ca.crt"
}
if (-not (Test-Path $CertPath)) {
  throw "Root CA certificate not found at $CertPath. Run scripts/tls/generate-pki.ps1 first."
}

$resolved = (Resolve-Path $CertPath).Path
& certutil.exe -user -addstore -f root $resolved | Out-Host
if ($LASTEXITCODE -ne 0) {
  throw "certutil failed to import $resolved (exit $LASTEXITCODE)"
}

$cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($resolved)
$existing = Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }
if (-not $existing) {
  throw "Root CA import reported success but the certificate was not found in Cert:\CurrentUser\Root"
}
Write-Host "Root CA is trusted in Cert:\CurrentUser\Root"
Write-Host ("Subject:   " + $cert.Subject)
Write-Host ("Thumbprint:" + $cert.Thumbprint)
Write-Host ("NotAfter:  " + $cert.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"))
