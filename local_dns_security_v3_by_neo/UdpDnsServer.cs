using System.Net;
using System.Net.Sockets;

namespace LocalDnsSecurityV3;

public sealed class UdpDnsServer
{
    private readonly AppConfig _config;
    private readonly DnsService _service;
    private readonly SecureLogger _log;

    public UdpDnsServer(AppConfig config, DnsService service, SecureLogger log)
    {
        _config = config;
        _service = service;
        _log = log;
    }

    public async Task RunAsync(CancellationToken token)
    {
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Parse(_config.BindHost), _config.Port));
        _log.Info($"SECURE DNS UDP listening on {_config.BindHost}:{_config.Port}");

        while (!token.IsCancellationRequested)
        {
            try
            {
                var packet = await udp.ReceiveAsync(token);
                if (!_service.AllowClient(packet.RemoteEndPoint.Address))
                    continue;

                if (packet.Buffer.Length > _config.MaxUdpPacketSize)
                {
                    _log.Warning($"DROP oversized UDP packet client={packet.RemoteEndPoint.Address} size={packet.Buffer.Length}");
                    continue;
                }

                var response = await _service.ResolveAsync(packet.Buffer, udpTransport: true, token);
                if (response is null) continue;

                await udp.SendAsync(response.AsMemory(), packet.RemoteEndPoint, token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.Error($"UDP error: {ex.Message}");
            }
        }
    }
}
