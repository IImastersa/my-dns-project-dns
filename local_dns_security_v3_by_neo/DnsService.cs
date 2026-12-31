using System.Net;
using System.Net.Sockets;

namespace LocalDnsSecurityV3;

public sealed class DnsService
{
    private readonly AppConfig _config;
    private readonly SecureLogger _log;
    private readonly RateLimiter _rateLimiter;
    private readonly DnsCache _cache;
    private readonly DnsOverTlsClient _dot;
    private readonly HashSet<string> _allowedClients;
    private readonly Dictionary<(string Name, ushort Type), LocalRecordConfig> _localRecords;
    private readonly HashSet<string> _localNames;
    private readonly BlocklistEngine _blocklist;
    private long _blockedQueries;

    public DnsService(AppConfig config, SecureLogger log)
    {
        _config = config;
        _log = log;
        _rateLimiter = new RateLimiter(config.RateLimitPerSecond);
        _cache = new DnsCache(config.CacheMaxEntries);
        _dot = new DnsOverTlsClient(config, log);
        _allowedClients = config.AllowedClients.ToHashSet(StringComparer.OrdinalIgnoreCase);
        _localRecords = new Dictionary<(string, ushort), LocalRecordConfig>();
        _localNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _blocklist = new BlocklistEngine(config, log);
        _log.Info($"Ad blocking ready: {_blocklist.BlockedDomainCount} blocked domains, {_blocklist.AllowedDomainCount} allowlisted domains");

        foreach (var record in config.LocalRecords)
        {
            var name = Canonical(record.Name);
            var type = record.Type.Equals("AAAA", StringComparison.OrdinalIgnoreCase) ? DnsPacket.TypeAAAA : DnsPacket.TypeA;
            _localRecords[(name, type)] = record;
            _localNames.Add(name);
        }
    }

    public bool AllowClient(IPAddress address)
    {
        var key = address.ToString();
        if (!_allowedClients.Contains(key))
        {
            _log.Warning($"ACL BLOCK client={key}");
            return false;
        }

        if (!_rateLimiter.Allow(key))
        {
            _log.Warning($"RATE LIMIT client={key}");
            return false;
        }

        return true;
    }

    public async Task<byte[]?> ResolveAsync(byte[] request, bool udpTransport, CancellationToken token)
    {
        DnsQuestion question;
        try
        {
            question = DnsPacket.ParseQuery(request);
        }
        catch (Exception ex)
        {
            _log.Warning($"DROP malformed DNS packet: {ex.Message}");
            return null;
        }

        if (question.Type == DnsPacket.TypeANY)
        {
            _log.Warning($"ANY BLOCK {question.Name}");
            return DnsPacket.BuildRefused(question);
        }


        if (_localNames.Contains(question.Name))
        {
            if (_localRecords.TryGetValue((question.Name, question.Type), out var local))
            {
                var ip = IPAddress.Parse(local.Value);
                _log.Info($"LOCAL {local.Type.ToUpperInvariant()} {question.Name} -> {ip}");
                return DnsPacket.BuildAddressAnswer(question, ip, local.Ttl);
            }

            _log.Info($"LOCAL NODATA type={question.Type} name={question.Name}");
            return DnsPacket.BuildNoData(question);
        }

        if (_blocklist.IsBlocked(question.Name))
        {
            var count = Interlocked.Increment(ref _blockedQueries);
            _log.Info($"ADBLOCK NXDOMAIN name={question.Name} total={count}");
            return DnsPacket.BuildNxDomain(question);
        }

        var cacheKey = DnsCache.MakeKey(request);
        var cached = _cache.Get(cacheKey, question.Id);
        if (cached is not null)
        {
            _log.Info($"CACHE type={question.Type} name={question.Name}");
            if (udpTransport && cached.Length > _config.MaxUdpPacketSize)
                return DnsPacket.BuildTruncated(question);
            return cached;
        }

        var response = await _dot.QueryAsync(request, token);
        if (response is null)
        {
            _log.Warning($"SERVFAIL type={question.Type} name={question.Name}");
            return DnsPacket.BuildServFail(question);
        }

        var ttl = DnsPacket.MinimumAnswerTtl(response, Math.Min(60, _config.CacheMaxTtlSeconds));
        ttl = Math.Clamp(ttl, 1, _config.CacheMaxTtlSeconds);
        _cache.Put(cacheKey, response, ttl);
        _log.Info($"DoT type={question.Type} name={question.Name} ttl={ttl}");

        if (udpTransport && response.Length > _config.MaxUdpPacketSize)
            return DnsPacket.BuildTruncated(question);

        return response;
    }

    private static string Canonical(string name) => name.Trim().TrimEnd('.').ToLowerInvariant();
}
