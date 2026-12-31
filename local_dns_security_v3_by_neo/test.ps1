$ErrorActionPreference = "Continue"
Write-Host "============================================================"
Write-Host "       Local DNS Security V3 Test - by Neo"
Write-Host "============================================================"
Write-Host ""
Write-Host "[1/3] Local record"
nslookup home.test 127.0.0.1
Write-Host ""
Write-Host "[2/3] Encrypted upstream resolution"
nslookup example.com 127.0.0.1
Write-Host ""
Write-Host "[3/3] Ad-block rule (expected NXDOMAIN)"
nslookup doubleclick.net 127.0.0.1
