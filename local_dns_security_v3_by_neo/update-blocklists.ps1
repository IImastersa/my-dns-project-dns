$ErrorActionPreference = "Stop"

$OutDir = Join-Path $PSScriptRoot "blocklists"
$OutFile = Join-Path $OutDir "blocklist.txt"
$TempFile = Join-Path $OutDir "blocklist.download.tmp"

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$Url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
Write-Host "Local DNS Security V3 - by Neo"
Write-Host "Downloading maintained ad/malware hosts list..."

Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $TempFile

if ((Get-Item $TempFile).Length -lt 1024) {
    Remove-Item $TempFile -Force -ErrorAction SilentlyContinue
    throw "Downloaded blocklist is unexpectedly small. Existing list was not replaced."
}

Move-Item -Force $TempFile $OutFile
Write-Host "Blocklist updated: $OutFile"
Write-Host "Restart NeoDNS to load the new list."
