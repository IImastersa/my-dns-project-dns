using System.Net;
using System.Net.Sockets;

namespace LocalDnsSecurityV3;

public sealed class TcpDnsServer
{
    private readonly AppConfig _config;
    private readonly DnsService _service;
    private readonly SecureLogger _log;

    public TcpDnsServer(AppConfig config, DnsService service, SecureLogger log)
    {
        _config = config;
        _service = service;
        _log = log;
    }

    public async Task RunAsync(CancellationToken token)
    {
        var listener = new TcpListener(IPAddress.Parse(_config.BindHost), _config.Port);
        listener.Start();
        _log.Info($"SECURE DNS TCP listening on {_config.BindHost}:{_config.Port}");

        try
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await listener.AcceptTcpClientAsync(token);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    break;
                }

                _ = HandleClientAsync(client, token);
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken serverToken)
    {
        using (client)
        {
            if (client.Client.RemoteEndPoint is not IPEndPoint remote || !_service.AllowClient(remote.Address))
                return;

            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(_config.TcpTimeoutSeconds));

            try
            {
                var stream = client.GetStream();
                var prefix = new byte[2];
                await stream.ReadExactlyAsync(prefix.AsMemory(), timeout.Token);
                var length = (prefix[0] << 8) | prefix[1];

                if (length < 12 || length > _config.MaxTcpPacketSize)
                {
                    _log.Warning($"DROP invalid TCP DNS length client={remote.Address} size={length}");
                    return;
                }

                var request = new byte[length];
                await stream.ReadExactlyAsync(request.AsMemory(), timeout.Token);
                var response = await _service.ResolveAsync(request, udpTransport: false, timeout.Token);
                if (response is null) return;

                var responsePrefix = new byte[] { (byte)(response.Length >> 8), (byte)response.Length };
                await stream.WriteAsync(responsePrefix.AsMemory(), timeout.Token);
                await stream.WriteAsync(response.AsMemory(), timeout.Token);
                await stream.FlushAsync(timeout.Token);
            }
            catch (OperationCanceledException)
            {
                _log.Warning($"TCP timeout client={remote.Address}");
            }
            catch (EndOfStreamException)
            {
                _log.Warning($"TCP connection closed early client={remote.Address}");
            }
            catch (Exception ex)
            {
                _log.Warning($"TCP client error client={remote.Address}: {ex.Message}");
            }
        }
    }
}
