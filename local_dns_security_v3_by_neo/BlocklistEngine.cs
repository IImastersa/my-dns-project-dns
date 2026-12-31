namespace LocalDnsSecurityV3;

public sealed class BlocklistEngine
{
    private readonly HashSet<string> _blocked = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _allowed = new(StringComparer.OrdinalIgnoreCase);
    private readonly SecureLogger _log;

    public int BlockedDomainCount => _blocked.Count;
    public int AllowedDomainCount => _allowed.Count;

    public BlocklistEngine(AppConfig config, SecureLogger log)
    {
        _log = log;
        foreach (var file in config.BlocklistFiles)
            LoadFile(file, _blocked, "blocklist");
        foreach (var file in config.AllowlistFiles)
            LoadFile(file, _allowed, "allowlist");
    }

    public bool IsBlocked(string name)
    {
        var domain = Canonical(name);
        if (domain.Length == 0 || IsAllowed(domain))
            return false;

        // Exact domain and every parent domain are checked. If example.com is
        // blocked, ads.a.example.com is blocked as well.
        var current = domain;
        while (true)
        {
            if (_blocked.Contains(current))
                return true;
            var dot = current.IndexOf('.');
            if (dot < 0)
                break;
            current = current[(dot + 1)..];
        }
        return false;
    }

    private bool IsAllowed(string domain)
    {
        var current = domain;
        while (true)
        {
            if (_allowed.Contains(current))
                return true;
            var dot = current.IndexOf('.');
            if (dot < 0)
                break;
            current = current[(dot + 1)..];
        }
        return false;
    }

    private void LoadFile(string path, HashSet<string> target, string kind)
    {
        if (!File.Exists(path))
        {
            _log.Warning($"{kind} file not found: {path}");
            return;
        }

        var before = target.Count;
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith('!'))
                continue;

            // Supports plain-domain lists and traditional hosts-file format.
            var hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash].Trim();
            if (line.Length == 0) continue;

            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            string candidate;
            if (parts.Length >= 2 && IsSinkAddress(parts[0]))
                candidate = parts[1];
            else
                candidate = parts[0];

            candidate = Canonical(candidate.TrimStart('|').TrimEnd('^'));
            if (IsValidDomain(candidate))
                target.Add(candidate);
        }

        _log.Info($"Loaded {target.Count - before} entries from {kind}: {path}");
    }

    private static bool IsSinkAddress(string value) =>
        value is "0.0.0.0" or "127.0.0.1" or "::" or "::1";

    private static bool IsValidDomain(string domain)
    {
        if (domain.Length is < 1 or > 253 || domain.Contains('/') || domain.Contains(':'))
            return false;
        var labels = domain.Split('.');
        if (labels.Length < 2) return false;
        foreach (var label in labels)
        {
            if (label.Length is < 1 or > 63) return false;
            if (label[0] == '-' || label[^1] == '-') return false;
            foreach (var c in label)
                if (!(char.IsLetterOrDigit(c) || c == '-')) return false;
        }
        return true;
    }

    private static string Canonical(string name) =>
        name.Trim().TrimEnd('.').ToLowerInvariant();
}
