namespace ServiceLib.Tests.Handler;

public class QuicFuscateHandlerTests
{
    [Test]
    public async Task BuildsNativeTunClientArguments()
    {
        var arguments = QuicFuscateHandler.BuildArguments("""{"remote":"vpn.example.com:443","qkey":"QKey-YWJjZA=="}""");
        await arguments.Should().Contain("--url https://vpn.example.com:443/ --tun");
        await arguments.Should().Contain("--cc-algorithm bbr3 --fec-mode auto");
        await CoreManager.ShouldRunAsSudo(false, ECoreType.QuicFuscate, true).Should().BeTrue();
    }

    [Test]
    public async Task RegistersNativeCliMetadataAndWritesMatchingTransportConfig()
    {
        var core = new CoreInfoManager().GetCoreInfo(ECoreType.QuicFuscate)!;
        await core.CoreExes!.Contains("quicfuscate").Should().BeTrue();
        await core.VersionArg.Should().BeEqualTo("--version");
        var file = Path.Combine(Path.GetTempPath(), $"quicfuscate-{Guid.NewGuid():N}.json");
        try
        {
            await File.WriteAllTextAsync(file, """{"remote":"vpn.example.com:443","qkey":"QKey-YWJjZA=="}""");
            var arguments = QuicFuscateHandler.GetArguments(core, file);
            var toml = await File.ReadAllTextAsync(file + ".toml");
            await arguments.Should().Contain("--config");
            await toml.Should().Contain("dynamic_wire_image = \"performance\"");
            await toml.Should().Contain("pmtu_max_mtu = 1232");
        }
        finally
        {
            File.Delete(file);
            File.Delete(file + ".toml");
        }
    }

    [Test]
    [Arguments("vpn.example.com:0", "QKey-YQ==")]
    [Arguments("vpn.example.com:65536", "QKey-YQ==")]
    [Arguments("vpn.example.com:443 --help", "QKey-YQ==")]
    [Arguments("vpn.example.com:443", "QKey-$(id)")]
    [Arguments("vpn.example.com:443", "QKey-YQ== --help")]
    public async Task RejectsInvalidOrInjectedArguments(string remote, string qkey)
    {
        var json = new JsonObject { ["remote"] = remote, ["qkey"] = qkey }.ToJsonString();
        var rejected = false;
        try { QuicFuscateHandler.BuildArguments(json); }
        catch (ArgumentException) { rejected = true; }
        await rejected.Should().BeTrue();
    }
}
