using System.Text;
using NetskopeLogAnalyzer.Core;
using Xunit;

namespace NetskopeLogAnalyzer.Tests;

/// <summary>
/// 4.5: política do Private Access no formato real do npadebuglog (blocos multilinha + “SRP version … built”),
/// montagem dividida entre arquivos girados, listas de steering/exceções e configuração completa (dados sintéticos).
/// </summary>
public class V45Tests
{
    private static readonly DateTime T0 = new(2026, 11, 23, 8, 0, 0);

    private static string Head(DateTime t, string msg, string src = "policy.cpp:1199:buildFromParsedImpl():0x7a14") =>
        $"[PC01:{t:yyyy-MM-dd HH:mm:ss.fff} -03:00] t34b3b [info] {src} {msg}";

    private static void Rule(StringBuilder sb, DateTime t, string kind, string policy, string app, string dest, string action = "forward", string? extra = null)
    {
        sb.AppendLine(Head(t, $"Adding {kind} Rule"));
        sb.AppendLine($"Policy Name: {policy}");
        sb.AppendLine($"App Name: [{app}]");
        sb.AppendLine(dest);
        sb.AppendLine($"Action:{action}");
        if (action == "drop") { sb.AppendLine("Stitcher::0"); sb.AppendLine(); return; }
        sb.AppendLine("Publishers:aaaa1111bbbb2222 cccc3333dddd4444 ");
        sb.AppendLine(extra ?? "Use Private DNS: true");
    }

    private static void Build(StringBuilder sb, DateTime t, bool withLegacy, bool split = false, StringBuilder? second = null)
    {
        Rule(sb, t, "Host", "[ZTNA] - 10 - ACESSO_INTRANET", "10 - ACESSO_INTRANET", "intranet.corp.example:tcp:80; tcp:443; udp:53; (#proto:3)");
        Rule(sb, t, "Subnet", "[ZTNA] - 20 - SERVIDORES", "20 - SERVIDORES", "10.20.0.0/16:tcp:3389; tcp:8080-8090; (#proto:25)");
        Rule(sb, t, "Domain", "[ZTNA] - DNS-Resolver", "DNS-Resolver", "*.corp.example:tcp:53; udp:53; (#proto:2)");
        var tail = split ? second! : sb;
        if (withLegacy) Rule(tail, t, "Host", "[ZTNA] - 30 - LEGADO", "30 - LEGADO", "10.9.9.9:tcp:21; (#proto:1)", extra: "Trust Self Signed Certs: true");
        Rule(tail, t, "Host", "default-service", "Default_Service", "*:tcp:0-65535; udp:0-65535; (#proto:2)", "drop");
        tail.AppendLine(Head(t, "Periodic authentication Enabled", "policy.cpp:677:updateReauthInfo():0x7a14"));
        tail.AppendLine(Head(t, $"SRP version 3 built in 25 ms, 62605 bytes, tenant [], user [ana@acme.example], #HostRules {(withLegacy ? 3 : 2)} #DomainRules 1 #SubnetRules 1.", "policy.cpp:807:buildTimed():0x7a14"));
    }

    /// <summary>Dois arquivos girados: a primeira montagem começa no .1 e termina no atual.</summary>
    private static (string Old, string Cur) Logs()
    {
        var old = new StringBuilder();
        var cur = new StringBuilder();
        Build(old, T0, withLegacy: true, split: true, second: cur);
        cur.AppendLine(Head(T0.AddMinutes(5), "Getting policy rule for host 10.20.5.9 ip 0905140a(10.20.5.9), proto 6 port 3389", "L3ClientChannel.cpp:325:getTunnelRule():0x7a14"));
        cur.AppendLine(Head(T0.AddMinutes(5), "Getting policy rule for host 10.20.5.9 ip 0905140a(10.20.5.9), proto 6 port 3389", "L3ClientChannel.cpp:325:getTunnelRule():0x0"));
        cur.AppendLine(Head(T0.AddMinutes(6), "Getting policy rule for host 192.168.50.5 ip 0532a8c0(192.168.50.5), proto 6 port 443", "L3ClientChannel.cpp:325:getTunnelRule():0x7a14"));
        cur.AppendLine(Head(T0.AddMinutes(6), "Getting policy rule for host 10.20.5.9 ip 0905140a(10.20.5.9), proto 6 port 9999", "L3ClientChannel.cpp:325:getTunnelRule():0x7a14"));
        // atualização 15 min depois: o app LEGADO saiu da política
        Build(cur, T0.AddMinutes(15), withLegacy: false);
        return (old.ToString(), cur.ToString());
    }

    private const string NsDebug = """
    2026/11/23 08:00:02.100000 stAgentSvc p1 t1 info npaConfigHandler.cpp:121 npaConfigHandler Adding TCP rule 10.20.0.0/16_3389,8080:8090
    2026/11/23 08:00:02.100000 stAgentSvc p1 t1 info npaConfigHandler.cpp:132 npaConfigHandler Adding UDP rule 100.64.0.0/16_0:65535
    2026/11/23 08:15:02.100000 stAgentSvc p1 t1 info npaConfigHandler.cpp:121 npaConfigHandler Adding TCP rule 10.20.0.0/16_3389
    """;

    private const string NsException = """
    { "Off Prem": { "ips": [ { "type": "local-subnet", "value": "100.64.0.0/10" } ], "names": [ "*.apple.com", "*.updates.example" ], "protocols": {} },
      "On Prem": { "ips": [ { "type": "local-subnet", "value": "100.64.0.0/10" } ], "names": [ "*.apple.com" ], "protocols": {} },
      "fail_close": { "domains": [ "login.example" ], "ips": [] }, "status": "success", "steering_config_name": "Padrão" }
    """;

    private const string NsSteering = """
    { "steering_config_name": "Padrão", "traffic_mode": "cloud", "domains": [ "achecker-acme.goskope.com" ],
      "onprem_labels": [ { "name": "Matriz", "config": { "onpremcheck": { "onprem_detection_method": "1", "onprem_host": "intranet.corp.example", "onprem_ip": "" } } } ] }
    """;

    private static AnalysisResult Run(string? domain = null)
    {
        var (old, cur) = Logs();
        var items = new[]
        {
            new SourceItem("npadebuglog.1.log", Encoding.UTF8.GetBytes(old)),
            new SourceItem("npadebuglog.log", Encoding.UTF8.GetBytes(cur)),
            new SourceItem("nsdebuglog.log", Encoding.UTF8.GetBytes(NsDebug)),
            new SourceItem("nsexception.json", Encoding.UTF8.GetBytes(NsException)),
            new SourceItem("nssteering.json", Encoding.UTF8.GetBytes(NsSteering)),
            new SourceItem("nsbypasscat.json", Encoding.UTF8.GetBytes("""{ "On Prem": { "webcat_ids": [ "40", "566" ] }, "webcat_ids": [ "40", "566" ], "status": "success" }""")),
            new SourceItem("nsconfig.json", Encoding.UTF8.GetBytes("""{ "clientConfig": { "configurationName": "Padrão TI" }, "nsgw": { "host": "gateway-acme.goskope.com" }, "cache": { "device_token": "abcdef123456" } }""")),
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
    public void MultilineRulesFromLatestBuild()
    {
        var p = Run().NpaPolicy;
        Assert.Equal(2, p.Builds.Count);
        Assert.All(p.Builds, b => Assert.False(b.Incomplete));
        Assert.Equal("ana@acme.example", p.Latest!.User);
        var cur = p.CurrentRules.ToList();
        Assert.Equal(4, cur.Count);
        var intranet = cur.Single(r => r.Destination == "intranet.corp.example");
        Assert.Equal("[ZTNA] - 10 - ACESSO_INTRANET", intranet.Policy);
        Assert.Equal("10 - ACESSO_INTRANET", intranet.App);
        Assert.Equal("Host", intranet.Kind);
        Assert.Equal("TCP 80, 443 · UDP 53", intranet.PortsText);
        Assert.Equal("encaminhar (permitido)", intranet.ActionText);
        Assert.Equal(2, intranet.Publishers.Count);
        Assert.True(intranet.PrivateDns == true);
        var net = cur.Single(r => r.Kind == "Sub-rede");
        Assert.Equal("10.20.0.0/16", net.Destination);
        Assert.True(net.PortsTruncated);
        Assert.Contains("+23 não listadas", net.PortsText);
        Assert.Equal("Domínio", cur.Single(r => r.Destination == "*.corp.example").Kind);
        var drop = cur.Single(r => r.IsCatchAll);
        Assert.Equal("descartar (bloqueado)", drop.ActionText);
    }

    [Fact]
    public void BuildSplitAcrossRotatedFilesIsStitchedAndChangeDetected()
    {
        var p = Run().NpaPolicy;
        Assert.Equal(5, p.Builds[0].Rules.Count);
        var legacy = p.Rules.Single(r => r.App == "30 - LEGADO");
        Assert.False(legacy.Current);
        Assert.True(legacy.TrustSelfSigned == true);
        Assert.Single(p.Removed);
        Assert.Empty(p.Added);
        Assert.Equal(T0.AddMinutes(15), p.LastChange);
        Assert.Equal(1, p.Builds[1].Removed);
        Assert.Contains(p.Apps, a => a.Name == "30 - LEGADO" && !a.Current);
        Assert.Equal(4, p.Policies.Count());
    }

    [Fact]
    public void LookupsAndIntercepts()
    {
        var p = Run().NpaPolicy;
        var rdp = p.Lookups.Single(l => l.Host == "10.20.5.9" && l.Port == 3389);
        Assert.Equal(2, rdp.Count);
        Assert.Equal("20 - SERVIDORES", rdp.MatchedApp);
        var outside = p.Lookups.Single(l => l.Host == "192.168.50.5");
        Assert.Null(outside.MatchedApp);
        Assert.True(outside.DefaultDrop);
        Assert.Equal("nenhuma — cai na regra padrão de bloqueio", Report.LookupText(outside));
        // porta fora da lista visível, mas a regra tem mais portas do que o log mostra
        Assert.StartsWith("talvez", p.Lookups.Single(l => l.Port == 9999).MatchedApp);
        var tcp = p.Intercepts.Single(i => i.Proto == "TCP");
        Assert.Equal("3389", tcp.Ports);
        Assert.Equal("todas", p.Intercepts.Single(i => i.Proto == "UDP").Ports);
    }

    [Fact]
    public void SteeringAndExceptionLists()
    {
        var r = Run();
        var names = r.PolicyLists.Single(l => l.Title == "Exceções — domínios");
        Assert.Equal("Domínio|On Prem|Off Prem", string.Join("|", names.Headers));
        Assert.Contains(names.Rows, x => x[0] == "*.apple.com" && x[1] == "sim" && x[2] == "sim");
        Assert.Contains(names.Rows, x => x[0] == "*.updates.example" && x[1] == "—" && x[2] == "sim");
        Assert.Contains(r.PolicyLists.Single(l => l.Title == "Exceções — IPs e redes").Rows, x => x[0] == "100.64.0.0/10" && x[1] == "rede local");
        Assert.Contains(r.PolicyLists.Single(l => l.Title == "Fail-close — exceções").Rows, x => x[0] == "login.example");
        Assert.Equal(2, r.PolicyLists.Single(l => l.Title == "Categorias web em bypass").Rows.Count);
        Assert.Contains("host=intranet.corp.example", r.PolicyLists.Single(l => l.Title.StartsWith("Detecção on-prem", StringComparison.Ordinal)).Rows[0][1]);
        Assert.True(r.ConfigFiles.Single(f => f.Name == "nsconfig.json").Entries.Single(e => e.Key == "cache.device_token").Masked);
    }

    [Fact]
    public void ReportAndFocus()
    {
        var md = Report.ToMarkdown(Run());
        Assert.Contains("## Políticas recebidas pelo cliente", md);
        Assert.Contains("[ZTNA] - 20 - SERVIDORES", md);
        Assert.Contains("### Exceções — domínios", md);
        Assert.DoesNotContain("abcdef123456", md);

        Assert.Equal("ok", Run("intranet.corp.example").Focus.Single().Checks.Single(c => c.Name.Contains("na política do Private Access", StringComparison.Ordinal)).Status);
        var miss = Run("192.168.50.5").Focus.Single().Checks.Single(c => c.Name.Contains("na política do Private Access", StringComparison.Ordinal));
        Assert.Equal("problema", miss.Status);
        Assert.Contains("regra padrão de bloqueio", miss.Detail);
        var old = Run("10.9.9.9").Focus.Single().Checks.Single(c => c.Name.Contains("na política do Private Access", StringComparison.Ordinal));
        Assert.Contains("havia em política anterior", old.Detail);
    }
}
