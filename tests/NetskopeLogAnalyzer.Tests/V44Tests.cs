using System.Text;
using NetskopeLogAnalyzer.Core;
using Xunit;

namespace NetskopeLogAnalyzer.Tests;

/// <summary>4.4: política do Private Access recebida (SRP) e configuração completa do pacote (dados sintéticos).</summary>
public class V44Tests
{
    private static readonly DateTime T0 = new(2026, 11, 23, 8, 0, 0);

    private static string Npa(DateTime t, string msg) => $"[PC01:{t:yyyy-MM-dd HH:mm:ss.fff} -03:00] t1 [info] policy.cpp:572:build():0x0 {msg}";

    private static void Srp(StringBuilder sb, DateTime t, bool withLegacy)
    {
        sb.AppendLine(Npa(t, "SRP live status is 1."));
        sb.AppendLine(Npa(t.AddSeconds(1), "Added protocols intranet.corp.example:tcp:80-80; tcp:443-443; tcp:8080-8090;"));
        sb.AppendLine(Npa(t.AddSeconds(1), "Added protocols 10.20.0.0/16:tcp:3389-3389; udp:53-53;"));
        sb.AppendLine(Npa(t.AddSeconds(1), "Added protocols *.erp.example:tcp:1-65535;"));
        sb.AppendLine(Npa(t.AddSeconds(2), "Adding Host Rule Name: Libera intranet  para TI intranet.corp.example:tcp:443-443; tcp:80-80;  Action:allow"));
        sb.AppendLine(Npa(t.AddSeconds(2), "Adding Host Rule Name: Bloqueia SSH srv-01.corp.example:tcp:22-22;  Action:block"));
        if (withLegacy) sb.AppendLine(Npa(t.AddSeconds(1), "Added protocols legado.corp.example:tcp:21-21;"));
    }

    private static string NpaLog()
    {
        var sb = new StringBuilder();
        Srp(sb, T0, withLegacy: true);
        sb.AppendLine(Npa(T0.AddMinutes(5), "Getting policy rule for host intranet.corp.example ip 3004064, proto 6 port 443"));
        sb.AppendLine(Npa(T0.AddMinutes(5).AddSeconds(1), "Getting policy rule for host intranet.corp.example ip 3004064, proto 6 port 443"));
        sb.AppendLine(Npa(T0.AddMinutes(6), "Getting policy rule for host 10.20.5.9 ip f200000a, proto 6 port 3389"));
        sb.AppendLine(Npa(T0.AddMinutes(7), "Getting policy rule for host desconhecido.corp.example ip 1, proto 6 port 443"));
        sb.AppendLine(Npa(T0.AddMinutes(7), "Tunnel DNS request for intranet.corp.example type: 1"));
        sb.AppendLine(Npa(T0.AddMinutes(8), "Private app segment list version 42 received from tenant"));
        // nova atualização 15 min depois: o app "legado" saiu da política
        Srp(sb, T0.AddMinutes(15), withLegacy: false);
        sb.AppendLine(Npa(T0.AddMinutes(30), "SRP live status is 0."));
        return sb.ToString();
    }

    private const string NsConfig = """
    {
      "clientConfig": { "configurationName": "Padrão TI", "protocol": "TLS", "clientUpdate": { "allowAutoUpdate": "true" }, "npa_client_allow_disable": "false" },
      "nsgw": { "host": "gateway-acme.goskope.com" },
      "cache": { "lastClientConfigUserEmail": "ana@acme.example", "authToken": "abcd1234efgh5678" },
      "tags": ["a", "b", "c"],
      "pem": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
    }
    """;

    private const string NpaApps = """
    { "private_apps": [ { "app_name": "ERP Financeiro", "host": "erp.fin.example,10.9.9.9", "protocols": [ { "type": "tcp", "port": "443" }, { "type": "udp", "port": "500-501" } ] } ] }
    """;

    private static AnalysisResult Run(string? domain = null)
    {
        var items = new[]
        {
            new SourceItem("npadebuglog.log", Encoding.UTF8.GetBytes(NpaLog())),
            new SourceItem("nsconfig.json", Encoding.UTF8.GetBytes(NsConfig)),
            new SourceItem("npaprivateapps.json", Encoding.UTF8.GetBytes(NpaApps)),
            new SourceItem("nsexception.json", Encoding.UTF8.GetBytes("{ invalido")),
        };
        var r = new Analyzer().AnalyzeItems(items);
        if (domain != null)
        {
            var o = new AnalysisOptions { Domain = domain };
            o.Symptoms.Add("npa");
            FocusAnalyzer.Run(r, o);
        }
        return r;
    }

    [Fact]
    public void PrivateAppsAndRulesFromNpaDebugLog()
    {
        var p = Run().NpaPolicy;
        var intranet = p.Apps.Single(a => a.Host == "intranet.corp.example");
        Assert.Equal("TCP 80, 443, 8080-8090", intranet.PortsText);
        Assert.True(intranet.Current);
        Assert.Equal("TCP 3389 · UDP 53", p.Apps.Single(a => a.Host == "10.20.0.0/16").PortsText);
        Assert.Equal("TCP todas", p.Apps.Single(a => a.Host == "*.erp.example").PortsText);
        // saiu da política na atualização seguinte
        Assert.False(p.Apps.Single(a => a.Host == "legado.corp.example").Current);
        Assert.Equal(2, p.Rules.Count);
        var allow = p.Rules.Single(x => x.Name == "Libera intranet  para TI");
        Assert.Equal("intranet.corp.example", allow.Host);
        Assert.Equal("permitir", allow.ActionText);
        Assert.Equal(2, allow.Seen);
        Assert.Equal("bloquear", p.Rules.Single(x => x.Host == "srv-01.corp.example").ActionText);
        Assert.Equal(new[] { 1, 1, 0 }, p.Pulls.Select(x => x.Status));
        Assert.Equal(T0.AddMinutes(15).AddSeconds(2), p.LastUpdate);
    }

    [Fact]
    public void LookupsMatchedToApps()
    {
        var p = Run().NpaPolicy;
        Assert.Equal(2, p.Lookups.Single(l => l.Host == "intranet.corp.example").Count);
        Assert.Equal("intranet.corp.example", p.Lookups.Single(l => l.Host == "intranet.corp.example").MatchedApp);
        Assert.Equal("10.20.0.0/16", p.Lookups.Single(l => l.Host == "10.20.5.9").MatchedApp);
        Assert.Null(p.Lookups.Single(l => l.Host == "desconhecido.corp.example").MatchedApp);
        Assert.Equal(1, p.TunnelDns["intranet.corp.example"]);
        // linha de política em formato desconhecido é preservada
        Assert.Contains(p.Other, o => o.Sample.Contains("Private app segment list version", StringComparison.Ordinal));
    }

    [Fact]
    public void PrivateAppsFromJson()
    {
        var p = Run().NpaPolicy;
        var erp = p.Apps.Where(a => a.Name == "ERP Financeiro").ToList();
        Assert.Equal(new[] { "10.9.9.9", "erp.fin.example" }, erp.Select(a => a.Host).OrderBy(h => h));
        Assert.All(erp, a => Assert.Equal("TCP 443 · UDP 500-501", a.PortsText));
        Assert.All(erp, a => Assert.Equal("npaprivateapps.json", a.Source));
    }

    [Fact]
    public void HostMatching()
    {
        Assert.True(NpaPolicyCollector.HostMatches("*.erp.example", "app.erp.example"));
        Assert.True(NpaPolicyCollector.HostMatches("10.20.0.0/16", "10.20.255.1"));
        Assert.False(NpaPolicyCollector.HostMatches("10.20.0.0/16", "10.21.0.1"));
        Assert.True(NpaPolicyCollector.HostMatches("10.0.0.1-10.0.0.50", "10.0.0.7"));
        Assert.False(NpaPolicyCollector.HostMatches("corp.example", "intranet.corp.example"));
    }

    [Fact]
    public void FullConfigWithSecretsMasked()
    {
        var r = Run();
        var cfg = r.ConfigFiles.Single(f => f.Name == "nsconfig.json");
        Assert.Contains(cfg.Entries, e => e.Key == "clientConfig.clientUpdate.allowAutoUpdate" && e.Value == "true");
        Assert.Contains(cfg.Entries, e => e.Key == "nsgw.host" && e.Value == "gateway-acme.goskope.com");
        Assert.Contains(cfg.Entries, e => e.Key == "tags" && e.Value == "(3) a, b, c");
        var tok = cfg.Entries.Single(e => e.Key == "cache.authToken");
        Assert.True(tok.Masked);
        Assert.DoesNotContain("abcd1234", tok.Value);
        Assert.True(cfg.Entries.Single(e => e.Key == "pem").Masked);
        Assert.NotNull(r.ConfigFiles.Single(f => f.Name == "nsexception.json").Error);
        Assert.Contains(r.ConfigFiles, f => f.Name == "npaprivateapps.json" && f.Entries.Any(e => e.Key == "private_apps[0].app_name"));
        var md = Report.ToMarkdown(r);
        Assert.Contains("## Política do Private Access recebida", md);
        Assert.Contains("Libera intranet  para TI", md);
        Assert.Contains("## Anexo: configuração completa do pacote", md);
        Assert.DoesNotContain("abcd1234efgh5678", md);
    }

    [Fact]
    public void FocusChecksAffectedPrivateApp()
    {
        var ok = Run("intranet.corp.example").Focus.Single().Checks.Single(c => c.Name.Contains("na política do Private Access", StringComparison.Ordinal));
        Assert.Equal("ok", ok.Status);
        var miss = Run("naoexiste.corp.example").Focus.Single().Checks.Single(c => c.Name.Contains("na política do Private Access", StringComparison.Ordinal));
        Assert.Equal("problema", miss.Status);
        var blocked = Run("srv-01.corp.example").Focus.Single().Checks.Single(c => c.Name.Contains("na política do Private Access", StringComparison.Ordinal));
        Assert.Equal("atenção", blocked.Status);
    }
}
