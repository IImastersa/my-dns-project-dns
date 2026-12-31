using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace LocalDnsSecurityV3;

public sealed class DnsCache
{
    private sealed record Entry(byte[] Data, DateTimeOffset ExpiresAt, long Sequence);

    private readonly int _maxEntries;
    private readonly ConcurrentDictionary<string, Entry> _entries = new();
    private long _sequence;

    public DnsCache(int maxEntries) => _maxEntries = maxEntries;

    public static string MakeKey(byte[] request)
    {
        var copy = request.ToArray();
        if (copy.Length >= 2)
        {
            copy[0] = 0;
            copy[1] = 0;
        }
        return Convert.ToHexString(SHA256.HashData(copy));
    }

    public byte[]? Get(string key, ushort transactionId)
    {
        if (!_entries.TryGetValue(key, out var entry))
            return null;

        if (entry.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            _entries.TryRemove(key, out _);
            return null;
        }

        var data = entry.Data.ToArray();
        if (data.Length >= 2)
        {
            data[0] = (byte)(transactionId >> 8);
            data[1] = (byte)transactionId;
        }
        return data;
    }

    public void Put(string key, byte[] response, int ttlSeconds)
    {
        var ttl = Math.Max(1, ttlSeconds);
        var seq = Interlocked.Increment(ref _sequence);
        _entries[key] = new Entry(response.ToArray(), DateTimeOffset.UtcNow.AddSeconds(ttl), seq);

        while (_entries.Count > _maxEntries)
        {
            var victim = _entries.OrderBy(pair => pair.Value.Sequence).FirstOrDefault();
            if (victim.Key is null)
                break;
            _entries.TryRemove(victim.Key, out _);
        }
    }
}
