using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace LocalDnsSecurityV3;

public sealed class DnsOverTlsClient
{
    private readonly AppConfig _config;
    private readonly SecureLogger _log;

    public DnsOverTlsClient(AppConfig config, SecureLogger log)
    {
        _config = config;
        _log = log;
    }

    public async Task<byte[]?> QueryAsync(byte[] request, CancellationToken outerToken)
    {
        foreach (var upstream in _config.Upstreams)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(outerToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(_config.UpstreamTimeoutSeconds));

            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(upstream.Host, upstream.Port, timeout.Token);
                tcp.NoDelay = true;

                await using var network = tcp.GetStream();
                await using var tls = new SslStream(network, leaveInnerStreamOpen: false);

                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = upstream.TlsName,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };

                // No custom certificate callback is supplied, so the platform performs
                // the normal certificate-chain and hostname validation for TargetHost.
                await tls.AuthenticateAsClientAsync(options, timeout.Token);

                if (!tls.IsAuthenticated || !tls.IsEncrypted)
                    throw new AuthenticationException("TLS connection is not authenticated and encrypted.");

                if (request.Length > ushort.MaxValue)
                    throw new InvalidDataException("DNS request exceeds DNS-over-TCP framing limit.");

                var prefix = new byte[] { (byte)(request.Length >> 8), (byte)request.Length };
                await tls.WriteAsync(prefix.AsMemory(), timeout.Token);
                await tls.WriteAsync(request.AsMemory(), timeout.Token);
                await tls.FlushAsync(timeout.Token);

                var responsePrefix = new byte[2];
                await tls.ReadExactlyAsync(responsePrefix.AsMemory(), timeout.Token);
                var responseLength = (responsePrefix[0] << 8) | responsePrefix[1];

                if (responseLength < 12 || responseLength > _config.MaxTcpPacketSize)
                    throw new InvalidDataException($"Invalid DoT response size: {responseLength}.");

                var response = new byte[responseLength];
                await tls.ReadExactlyAsync(response.AsMemory(), timeout.Token);

                if (!DnsPacket.ValidateUpstreamResponse(request, response))
                    throw new InvalidDataException("DoT response failed transaction ID/question validation.");

                return response;
            }
            catch (OperationCanceledException) when (!outerToken.IsCancellationRequested)
            {
                _log.Warning($"DoT timeout via {upstream.Host}:{upstream.Port}");
            }
            catch (Exception ex)
            {
                _log.Warning($"DoT upstream {upstream.Host}:{upstream.Port} failed: {ex.Message}");
            }
        }

        return null;
    }
}
