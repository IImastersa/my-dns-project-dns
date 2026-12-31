# Local DNS Security V3
## by Neo

A local-only DNS resolver/forwarder for Windows 11 built with C# and .NET 8.

### What it does

- Listens only on `127.0.0.1` / localhost by default
- Local DNS records such as `home.test`
- Ad/tracker domain blocking using local blocklists
- Allowlist support for false positives
- Parent-domain matching, so blocking `ads.example.com` can cover its subdomains
- DNS-over-TLS upstream forwarding on TCP/853
- Normal .NET TLS certificate-chain and hostname validation
- Exact-IP ACL
- Per-client rate limiting
- Blocks DNS `ANY`
- UDP/TCP packet-size limits
- TCP and upstream timeouts
- Bounded DNS cache
- Transaction-ID and DNS-question validation for upstream replies
- Rotating security logs
- Configuration validation before binding

> DNS blocking improves privacy and blocks many known advertising/tracking or malicious domains, but it cannot provide complete protection from every online threat. Keep Windows, your browser and Microsoft Defender/another trusted endpoint protection product updated as well.

## Start

Open VS Code as Administrator, open this folder, then run:

```powershell
dotnet restore
dotnet build -c Release
dotnet run -c Release
```

Expected banner:

```text
============================================================
              LOCAL DNS SECURITY V3
                       by Neo
============================================================
Localhost DNS + Ad/Tracker Blocking + DNS-over-TLS
Protection: ACL=ON RateLimit=ON CacheLimit=ON ANY=BLOCK DoT=ON TLSVerify=ON AdBlock=ON
```

## Update the ad-block list

```powershell
.\update-blocklists.ps1
```

The updater downloads the maintained base hosts list from the StevenBlack/hosts project. The base list combines domains associated with advertising, malware and tracking. Restart the DNS server after updating.

## Test

```powershell
nslookup home.test 127.0.0.1
nslookup example.com 127.0.0.1
nslookup doubleclick.net 127.0.0.1
```

The blocked-domain test should return `NXDOMAIN`.

## Make Windows use NeoDNS

```powershell
.\use-local-dns.ps1 -InterfaceAlias "Ethernet 2"
```

Restore automatic DNS:

```powershell
.\restore-dns.ps1 -InterfaceAlias "Ethernet 2"
```

## Logs

```text
logs\security-dns.log
```

Log entries are branded with `[NeoDNS]`.

## Files

- `Program.cs` — entry point and branded console
- `DnsService.cs` — resolver pipeline
- `DnsPacket.cs` — DNS parsing/validation and response building
- `DnsOverTlsClient.cs` — encrypted upstream queries
- `DnsCache.cs` — bounded response cache
- `BlocklistEngine.cs` — block/allow-list matching
- `RateLimiter.cs` — per-client query limiting
- `UdpDnsServer.cs` / `TcpDnsServer.cs` — listeners
- `SecureLogger.cs` — rotating log
- `config.json` — configuration
- `blocklists/` — blocking/allowing rules

Copyright © Neo. Project branding: **by Neo**.
