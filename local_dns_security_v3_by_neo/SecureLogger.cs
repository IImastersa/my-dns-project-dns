using System.Text;

namespace LocalDnsSecurityV3;

public sealed class SecureLogger
{
    private readonly string _path;
    private readonly long _maxBytes;
    private readonly int _backups;
    private readonly object _gate = new();

    public SecureLogger(string path, long maxBytes, int backups)
    {
        _path = path;
        _maxBytes = maxBytes;
        _backups = backups;

        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
    }

    public void Info(string message) => Write("INFO", message);
    public void Warning(string message) => Write("WARN", message);
    public void Error(string message) => Write("ERROR", message);

    private void Write(string level, string message)
    {
        var safe = message.Replace('\r', ' ').Replace('\n', ' ');
        var line = $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz} [{level}] [NeoDNS] {safe}";
        Console.WriteLine(line);

        lock (_gate)
        {
            try
            {
                RotateIfNeeded();
                File.AppendAllText(_path, line + Environment.NewLine, new UTF8Encoding(false));
            }
            catch
            {
                // DNS must keep running if file logging temporarily fails.
            }
        }
    }

    private void RotateIfNeeded()
    {
        if (!File.Exists(_path) || new FileInfo(_path).Length < _maxBytes)
            return;

        for (var i = _backups; i >= 1; i--)
        {
            var current = i == 1 ? _path : $"{_path}.{i - 1}";
            var next = $"{_path}.{i}";

            if (File.Exists(next))
                File.Delete(next);

            if (File.Exists(current))
                File.Move(current, next);
        }
    }
}
