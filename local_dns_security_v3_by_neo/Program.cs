using System.Net.Sockets;

namespace LocalDnsSecurityV3;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        var configPath = args.Length >= 2 && args[0] == "--config" ? args[1] : "config.json";

        AppConfig config;
        try
        {
            config = AppConfig.Load(configPath);
            config.Validate();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Configuration error: {ex.Message}");
            return 2;
        }

        var log = new SecureLogger(config.LogFile, config.LogMaxBytes, config.LogBackups);
        var service = new DnsService(config, log);
        using var stop = new CancellationTokenSource();

        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            stop.Cancel();
        };

        Console.WriteLine("Local DNS Security V3");
        Console.WriteLine("Protection: ACL=ON RateLimit=ON CacheLimit=ON ANY=BLOCK DoT=ON TLSVerify=ON");

        try
        {
            var udp = new UdpDnsServer(config, service, log);
            var tasks = new List<Task> { udp.RunAsync(stop.Token) };

            if (config.TcpEnabled)
            {
                var tcp = new TcpDnsServer(config, service, log);
                tasks.Add(tcp.RunAsync(stop.Token));
            }

            await Task.WhenAll(tasks);
            return 0;
        }
        catch (SocketException ex)
        {
            log.Error($"Socket error: {ex.Message}");
            Console.Error.WriteLine("If port 53 is in use, stop the other DNS service. On Windows, run VS Code/PowerShell as Administrator.");
            return 3;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (Exception ex)
        {
            log.Error($"Fatal error: {ex}");
            return 1;
        }
    }
}
