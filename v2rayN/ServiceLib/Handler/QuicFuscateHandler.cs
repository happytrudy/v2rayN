using System.Text.Json;
using System.Text.RegularExpressions;

namespace ServiceLib.Handler;

public static class QuicFuscateHandler
{
    public static string BuildArguments(string json)
    {
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        var remote = root.GetProperty("remote").GetString() ?? "";
        var qkey = root.GetProperty("qkey").GetString() ?? "";
        if (!Uri.TryCreate($"https://{remote}", UriKind.Absolute, out var endpoint)
            || endpoint.HostNameType != UriHostNameType.Dns
            || !remote.Contains(':')
            || endpoint.Port is < 1 or > 65535
            || !Regex.IsMatch(remote, @"\A[a-zA-Z0-9.-]+:[0-9]{1,5}\z")
            || endpoint.Host.Split('.').Any(label => !Regex.IsMatch(label, @"\A[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\z")))
        {
            throw new ArgumentException("QuicFuscate remote must be a DNS hostname and port matching the server certificate.");
        }
        if (!Regex.IsMatch(qkey, @"\AQKey-[a-zA-Z0-9_+/=-]+\z") || qkey.Length > 65536)
        {
            throw new ArgumentException("QuicFuscate requires a server-issued QKey.");
        }
        return $"client --remote {remote} --qkey {qkey} --url https://{remote}/ --tun --tun-mtu 1280 --cc-algorithm bbr3 --fec-mode auto --heartbeat-timeout-ms 60000";
    }

    public static string GetArguments(CoreInfo coreInfo, string configPath)
    {
        if (coreInfo.CoreType != ECoreType.QuicFuscate)
        {
            return string.Format(coreInfo.Arguments, coreInfo.AbsolutePath ? Utils.GetBinConfigPath(configPath).AppendQuotes() : configPath);
        }
        var fullPath = Utils.GetBinConfigPath(configPath);
        var arguments = BuildArguments(File.ReadAllText(fullPath));
        var transportPath = fullPath + ".toml";
        File.WriteAllText(transportPath, """
            [engine]
            mode = "client"
            [stealth]
            mode = "dynamic"
            dynamic_wire_image = "performance"
            [connection]
            idle_timeout_ms = 60000
            [fec]
            mode = "auto"
            stream_every = 3
            enable_partial = true
            [transport]
            cc_algorithm = "bbr3"
            mtu = 1280
            max_udp_payload = 1232
            pmtu_min_mtu = 1200
            pmtu_max_mtu = 1232
            max_idle_timeout = 60000
            initial_rtt_ms = 200
            enable_pacing = true
            [interface]
            type = "tun"
            tun_mtu = 1280
            """);
        return arguments + " --config " + transportPath.AppendQuotes();
    }
}
