using System.Buffers.Binary;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SkyChannelBroker;

public sealed record Op13Request(int Instance, byte[] Identifier);

/// <summary>
/// 网易发烧平台 (LHMW_FG_Main) WM_COPYDATA 二进制协议封包与解包。
/// </summary>
public static partial class FeverIpcProtocol
{
    public const string HostWindowClass = "LHMW_FG_Main";
    public const int OpCodeTicketRequest = 13;
    public const int OpCodeTicketResponse = 14;

    private const string XorHex =
        "4c85667cf22497662300819a8e03cbc7901d15ea463d7bacc36fbda7277813b4" +
        "8e7cee311aa2a72d09e5b315de16379c940c7f53949007a7b016534c32f641dc" +
        "88e4175eb1038cd48456ee4e108c20f3648cc591ae75f343a3d64316cf9329bd" +
        "cb8581c8db100d1a05f087cb1318f5c4f994eeb573d05c1e41c96f409b561846" +
        "3ee0d3f8a26901170ca5c6fd2a1ec90cfea21c3de8ecf9d406220a3ff7b6da73" +
        "c8c4efeffa33062499adf61ba32d230f45d4d16c59476477a653e4a52aaf62dc" +
        "c1897bfb9bfd03efff932c1cd59c6e91968b19bdc82531288a1acb3a92dffa09" +
        "7b0d9154addc3379851a41a25746ae6d23bb2480b155b68b297fd9d22c2e5fbc" +
        "cfd1bed01575f63a0b966da3b19271a22c224c9dde51b0247b3a2bcac44763b4" +
        "47c13c0cece78000a0d191f9379af2be052f21a9015a7220fb4c914499c9c676" +
        "f4feba3bf9191292b92a82d7c4d0ec2562ab1761b595807b70359afb889ac1a3" +
        "d314c00257684514d44c242994aec3a5ef4cc14e4173c2e324f624e2fd4dec15" +
        "48e25db7c336ad807b446f9ab8ab32be23806c71a3bcbf77f0f131b572021e2a" +
        "c9460e9f25aa142dc52b2dba54c10e8513c79b87a020a3013945a33aefb3894c" +
        "54cf1b98055f373e877b10a6830d32bf4038420e8627677a4b5b57a5a73c039f" +
        "76e505c656989efff5284b901125cb78";

    public static readonly byte[] XorTable = Convert.FromHexString(XorHex);

    private static readonly JsonSerializerOptions CompactJson = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
    };

    [GeneratedRegex(@"^LHMW_FG_clientFGp(.+)_i(\d+)$", RegexOptions.CultureInvariant)]
    private static partial Regex ClientClassRegex();

    public static byte[] XorBytes(ReadOnlySpan<byte> data)
    {
        var output = new byte[data.Length];
        for (var i = 0; i < data.Length; i++)
        {
            output[i] = (byte)(data[i] ^ XorTable[i % XorTable.Length]);
        }

        return output;
    }

    public static bool TryParseClientClassName(string className, out string gameId, out int instance)
    {
        gameId = "";
        instance = -1;
        if (string.IsNullOrEmpty(className)) return false;

        var m = ClientClassRegex().Match(className);
        if (!m.Success || !int.TryParse(m.Groups[2].Value, out instance))
        {
            return false;
        }

        gameId = m.Groups[1].Value;
        return true;
    }

    public static bool TryParseOp13Packet(ReadOnlySpan<byte> raw, out Op13Request? request)
    {
        request = null;
        if (raw.Length < 12) return false;

        var opcode = BinaryPrimitives.ReadInt32LittleEndian(raw.Slice(4, 4));
        if (opcode != OpCodeTicketRequest) return false;

        var payload = XorBytes(raw.Slice(12));
        if (payload.Length < 260) return false;

        var instance = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(0, 4)) - 101;
        var identifier = payload.AsSpan(4, 256).ToArray();
        request = new Op13Request(instance, identifier);
        return true;
    }

    public static byte[] BuildOp14Packet(string loginChannel, string ticket)
    {
        var json = JsonSerializer.Serialize(new Dictionary<string, string>
        {
            ["login_channel"] = loginChannel,
            ["ticket"] = ticket,
        }, CompactJson);
        var plainBody = Encoding.UTF8.GetBytes(json);
        var encryptedBody = XorBytes(plainBody);

        var packet = new byte[12 + encryptedBody.Length];
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(0, 4), (uint)plainBody.Length);
        BinaryPrimitives.WriteInt32LittleEndian(packet.AsSpan(4, 4), OpCodeTicketResponse);
        BinaryPrimitives.WriteUInt32LittleEndian(packet.AsSpan(8, 4), 0);
        encryptedBody.CopyTo(packet.AsSpan(12));
        return packet;
    }
}
