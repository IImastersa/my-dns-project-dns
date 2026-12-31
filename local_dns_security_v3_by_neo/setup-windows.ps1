# Run as Administrator
$ErrorActionPreference = "Stop"
Write-Host "============================================================"
Write-Host "           Local DNS Security V3 - by Neo"
Write-Host "============================================================"

if (-not (Get-Command dotnet -ErrorAction SilentlyContinue)) {
    throw ".NET 8 SDK was not found. Install the .NET 8 SDK first."
}

dotnet restore
dotnet build -c Release

Write-Host ""
Write-Host "Build complete. Start with:"
Write-Host "dotnet run -c Release"
