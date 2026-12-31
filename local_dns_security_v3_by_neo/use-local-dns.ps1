param([string]$InterfaceAlias = "Ethernet 2")
$ErrorActionPreference = "Stop"
Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ServerAddresses "127.0.0.1"
Clear-DnsClientCache
Write-Host "DNS for '$InterfaceAlias' now points to 127.0.0.1 (NeoDNS)."
