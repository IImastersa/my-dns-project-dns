using System.Net;
using System.Net.Sockets;
using System.Text;

namespace LocalDnsSecurityV3;

public sealed record DnsQuestion(ushort Id, string Name, ushort Type, ushort Class, byte[] QuestionWire);

public static class DnsPacket
{
    public const ushort TypeA = 1;
    public const ushort TypeAAAA = 28;
    public const ushort TypeANY = 255;

    public static DnsQuestion ParseQuery(byte[] packet)
    {
        if (packet.Length < 12)
            throw new InvalidDataException("DNS packet is shorter than 12 bytes.");

        var id = ReadU16(packet, 0);
        var flags = ReadU16(packet, 2);
        if ((flags & 0x8000) != 0)
            throw new InvalidDataException("Received a DNS response on the query listener.");

        var qdCount = ReadU16(packet, 4);
        if (qdCount != 1)
            throw new InvalidDataException("Exactly one DNS question is required.");

        var offset = 12;
        var name = ReadName(packet, ref offset);
        if (offset + 4 > packet.Length)
            throw new InvalidDataException("Truncated DNS question.");

        var type = ReadU16(packet, offset);
        var qclass = ReadU16(packet, offset + 2);
        offset += 4;

        return new DnsQuestion(id, Canonical(name), type, qclass, packet[12..offset]);
    }

    public static bool ValidateUpstreamResponse(byte[] request, byte[] response)
    {
        if (request.Length < 12 || response.Length < 12)
            return false;

        if (request[0] != response[0] || request[1] != response[1])
            return false;

        var responseFlags = ReadU16(response, 2);
        if ((responseFlags & 0x8000) == 0)
            return false;

        try
        {
            var rq = ParseQuery(request);
            var rp = ParseResponseQuestion(response);
            return rq.Type == rp.Type && rq.Class == rp.Class &&
                   string.Equals(rq.Name, rp.Name, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public static byte[] BuildAddressAnswer(DnsQuestion q, IPAddress address, uint ttl)
    {
        var expectedType = address.AddressFamily == AddressFamily.InterNetwork ? TypeA : TypeAAAA;
        if (q.Type != expectedType)
            throw new InvalidOperationException("Question type does not match local address family.");

        using var ms = new MemoryStream();
        WriteU16(ms, q.Id);
        WriteU16(ms, 0x8180); // QR=1, RD=1, RA=1, NOERROR
        WriteU16(ms, 1);
        WriteU16(ms, 1);
        WriteU16(ms, 0);
        WriteU16(ms, 0);
        ms.Write(q.QuestionWire);

        WriteU16(ms, 0xC00C); // name pointer to QNAME at offset 12
        WriteU16(ms, expectedType);
        WriteU16(ms, 1);
        WriteU32(ms, ttl);
        var bytes = address.GetAddressBytes();
        WriteU16(ms, checked((ushort)bytes.Length));
        ms.Write(bytes);
        return ms.ToArray();
    }

    public static byte[] BuildNoData(DnsQuestion q) => BuildError(q, 0);
    public static byte[] BuildServFail(DnsQuestion q) => BuildError(q, 2);
    public static byte[] BuildNxDomain(DnsQuestion q) => BuildError(q, 3);
    public static byte[] BuildRefused(DnsQuestion q) => BuildError(q, 5);

    public static byte[] BuildTruncated(DnsQuestion q)
    {
        using var ms = new MemoryStream();
        WriteU16(ms, q.Id);
        WriteU16(ms, 0x8380); // QR=1, TC=1, RD=1, RA=1
        WriteU16(ms, 1);
        WriteU16(ms, 0);
        WriteU16(ms, 0);
        WriteU16(ms, 0);
        ms.Write(q.QuestionWire);
        return ms.ToArray();
    }

    public static int MinimumAnswerTtl(byte[] response, int fallback)
    {
        try
        {
            if (response.Length < 12)
                return fallback;

            var qd = ReadU16(response, 4);
            var an = ReadU16(response, 6);
            var offset = 12;

            for (var i = 0; i < qd; i++)
            {
                ReadName(response, ref offset);
                if (offset + 4 > response.Length) return fallback;
                offset += 4;
            }

            var min = int.MaxValue;
            for (var i = 0; i < an; i++)
            {
                ReadName(response, ref offset);
                if (offset + 10 > response.Length) return fallback;
                offset += 4; // type + class
                var ttl = ReadU32(response, offset);
                offset += 4;
                var rdLength = ReadU16(response, offset);
                offset += 2;
                if (offset + rdLength > response.Length) return fallback;
                if (ttl > 0) min = Math.Min(min, (int)Math.Min(ttl, int.MaxValue));
                offset += rdLength;
            }

            return min == int.MaxValue ? fallback : min;
        }
        catch
        {
            return fallback;
        }
    }

    private static DnsQuestion ParseResponseQuestion(byte[] packet)
    {
        if (packet.Length < 12) throw new InvalidDataException();
        if (ReadU16(packet, 4) != 1) throw new InvalidDataException();
        var offset = 12;
        var name = ReadName(packet, ref offset);
        if (offset + 4 > packet.Length) throw new InvalidDataException();
        var type = ReadU16(packet, offset);
        var qclass = ReadU16(packet, offset + 2);
        offset += 4;
        return new DnsQuestion(ReadU16(packet, 0), Canonical(name), type, qclass, packet[12..offset]);
    }

    private static byte[] BuildError(DnsQuestion q, ushort rcode)
    {
        using var ms = new MemoryStream();
        WriteU16(ms, q.Id);
        WriteU16(ms, (ushort)(0x8180 | rcode));
        WriteU16(ms, 1);
        WriteU16(ms, 0);
        WriteU16(ms, 0);
        WriteU16(ms, 0);
        ms.Write(q.QuestionWire);
        return ms.ToArray();
    }

    private static string ReadName(byte[] packet, ref int offset)
    {
        var labels = new List<string>();
        var jumps = 0;
        var cursor = offset;
        var jumped = false;

        while (true)
        {
            if (cursor >= packet.Length) throw new InvalidDataException("Invalid DNS name.");
            if (++jumps > 128) throw new InvalidDataException("Too many DNS compression jumps.");

            var length = packet[cursor++];
            if (length == 0)
            {
                if (!jumped) offset = cursor;
                break;
            }

            if ((length & 0xC0) == 0xC0)
            {
                if (cursor >= packet.Length) throw new InvalidDataException("Truncated compression pointer.");
                var pointer = ((length & 0x3F) << 8) | packet[cursor++];
                if (pointer >= packet.Length) throw new InvalidDataException("Compression pointer outside packet.");
                if (!jumped) offset = cursor;
                cursor = pointer;
                jumped = true;
                continue;
            }

            if ((length & 0xC0) != 0 || length > 63)
                throw new InvalidDataException("Invalid DNS label length.");
            if (cursor + length > packet.Length)
                throw new InvalidDataException("DNS label exceeds packet boundary.");

            labels.Add(Encoding.ASCII.GetString(packet, cursor, length));
            cursor += length;
            if (!jumped) offset = cursor;
        }

        return string.Join('.', labels);
    }

    private static string Canonical(string name) => name.Trim().TrimEnd('.').ToLowerInvariant();

    private static ushort ReadU16(byte[] b, int o) => (ushort)((b[o] << 8) | b[o + 1]);
    private static uint ReadU32(byte[] b, int o) => ((uint)b[o] << 24) | ((uint)b[o + 1] << 16) | ((uint)b[o + 2] << 8) | b[o + 3];
    private static void WriteU16(Stream s, ushort v) { s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v); }
    private static void WriteU32(Stream s, uint v) { s.WriteByte((byte)(v >> 24)); s.WriteByte((byte)(v >> 16)); s.WriteByte((byte)(v >> 8)); s.WriteByte((byte)v); }
}
