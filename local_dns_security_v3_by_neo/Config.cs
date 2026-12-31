using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace LocalDnsSecurityV3;

public sealed class AppConfig
{
    public string BindHost { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 53;
    public bool TcpEnabled { get; set; } = true;
    public int TcpTimeoutSeconds { get; set; } = 4;
    public int UpstreamTimeoutSeconds { get; set; } = 4;
    public int MaxUdpPacketSize { get; set; } = 1232;
    public int MaxTcpPacketSize { get; set; } = 65535;
    public int CacheMaxEntries { get; set; } = 512;
    public int CacheMaxTtlSeconds { get; set; } = 300;
    public int RateLimitPerSecond { get; set; } = 30;
    public List<string> AllowedClients { get; set; } = ["127.0.0.1", "::1"];
    public List<UpstreamConfig> Upstreams { get; set; } = [];
    public List<LocalRecordConfig> LocalRecords { get; set; } = [];
    public List<string> BlocklistFiles { get; set; } = ["blocklists/blocklist.txt"];
    public List<string> AllowlistFiles { get; set; } = ["blocklists/allowlist.txt"];
    public string LogFile { get; set; } = "logs/security-dns.log";
    public long LogMaxBytes { get; set; } = 2 * 1024 * 1024;
    public int LogBackups { get; set; } = 5;

    public static AppConfig Load(string path)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException($"Configuration file not found: {path}");

        var json = File.ReadAllText(path);
        var cfg = JsonSerializer.Deserialize<AppConfig>(json, new JsonSerializerOptions
        {
            PropertyNameCaseInsensitive = true
        });

        return cfg ?? throw new InvalidDataException("config.json is empty or invalid.");
    }

    public void Validate()
    {
        if (BindHost is not ("127.0.0.1" or "::1"))
            throw new InvalidDataException("Security V3 only permits BindHost 127.0.0.1 or ::1.");

        if (Port is < 1 or > 65535)
            throw new InvalidDataException("Port must be between 1 and 65535.");

        if (TcpTimeoutSeconds is < 1 or > 120)
            throw new InvalidDataException("TcpTimeoutSeconds must be between 1 and 120.");

        if (UpstreamTimeoutSeconds is < 1 or > 120)
            throw new InvalidDataException("UpstreamTimeoutSeconds must be between 1 and 120.");

        if (MaxUdpPacketSize is < 512 or > 4096)
            throw new InvalidDataException("MaxUdpPacketSize must be between 512 and 4096.");

        if (MaxTcpPacketSize is < 512 or > 65535)
            throw new InvalidDataException("MaxTcpPacketSize must be between 512 and 65535.");

        if (CacheMaxEntries is < 1 or > 100000)
            throw new InvalidDataException("CacheMaxEntries must be between 1 and 100000.");

        if (CacheMaxTtlSeconds is < 1 or > 86400)
            throw new InvalidDataException("CacheMaxTtlSeconds must be between 1 and 86400.");

        if (RateLimitPerSecond is < 1 or > 100000)
            throw new InvalidDataException("RateLimitPerSecond must be between 1 and 100000.");

        if (AllowedClients.Count == 0)
            throw new InvalidDataException("AllowedClients cannot be empty.");

        foreach (var ipText in AllowedClients)
        {
            if (!IPAddress.TryParse(ipText, out _))
                throw new InvalidDataException($"Invalid AllowedClients IP: {ipText}");
        }

        if (Upstreams.Count == 0)
            throw new InvalidDataException("At least one DNS-over-TLS upstream is required.");

        foreach (var upstream in Upstreams)
        {
            if (string.IsNullOrWhiteSpace(upstream.Host))
                throw new InvalidDataException("Upstream Host cannot be empty.");
            if (upstream.Port is < 1 or > 65535)
                throw new InvalidDataException($"Invalid upstream port for {upstream.Host}.");
            if (string.IsNullOrWhiteSpace(upstream.TlsName))
                throw new InvalidDataException($"TlsName cannot be empty for {upstream.Host}.");
        }

        if (BlocklistFiles.Any(string.IsNullOrWhiteSpace))
            throw new InvalidDataException("BlocklistFiles contains an empty path.");

        if (AllowlistFiles.Any(string.IsNullOrWhiteSpace))
            throw new InvalidDataException("AllowlistFiles contains an empty path.");

        foreach (var record in LocalRecords)
        {
            if (string.IsNullOrWhiteSpace(record.Name))
                throw new InvalidDataException("Local record Name cannot be empty.");

            var type = record.Type.Trim().ToUpperInvariant();
            if (type is not ("A" or "AAAA"))
                throw new InvalidDataException($"Unsupported local record type: {record.Type}. This build supports A and AAAA.");

            if (!IPAddress.TryParse(record.Value, out var ip))
                throw new InvalidDataException($"Invalid local record address: {record.Value}");

            if (type == "A" && ip.AddressFamily != AddressFamily.InterNetwork)
                throw new InvalidDataException($"A record requires IPv4: {record.Name}");

            if (type == "AAAA" && ip.AddressFamily != AddressFamily.InterNetworkV6)
                throw new InvalidDataException($"AAAA record requires IPv6: {record.Name}");

            if (record.Ttl is < 1 or > 86400)
                throw new InvalidDataException($"TTL must be between 1 and 86400 for {record.Name}");
        }

        if (LogMaxBytes < 64 * 1024)
            throw new InvalidDataException("LogMaxBytes must be at least 65536.");

        if (LogBackups is < 1 or > 50)
            throw new InvalidDataException("LogBackups must be between 1 and 50.");
    }
}

public sealed class UpstreamConfig
{
    public string Host { get; set; } = "";
    public int Port { get; set; } = 853;
    public string TlsName { get; set; } = "";
}

public sealed class LocalRecordConfig
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "A";
    public string Value { get; set; } = "127.0.0.1";
    public uint Ttl { get; set; } = 60;
}
