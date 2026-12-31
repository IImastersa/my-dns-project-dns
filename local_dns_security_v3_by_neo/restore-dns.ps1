param([string]$InterfaceAlias = "Ethernet 2")
$ErrorActionPreference = "Stop"
Set-DnsClientServerAddress -InterfaceAlias $InterfaceAlias -ResetServerAddresses
Clear-DnsClientCache
Write-Host "Automatic DNS restored for '$InterfaceAlias'."
