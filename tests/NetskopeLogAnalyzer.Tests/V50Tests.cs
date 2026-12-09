using System.Text;
using NetskopeLogAnalyzer.Core;
using Xunit;

namespace NetskopeLogAnalyzer.Tests;

/// <summary>
/// 5.0: calibração — falhas logo depois de ligar, voltar da suspensão ou reiniciar o serviço não são problema;
/// falha do canal de controle nunca é crítica; Experience Score e disponibilidade não existem mais (dados sintéticos).
/// </summary>
public class V50Tests
{
    private static string L(DateTime t, string level, string src, string msg) => $"{t:yyyy/MM/dd HH:mm:ss}.123456 stAgentSvc p1a2b t3c4d {level} {src} {msg}";
    private static readonly DateTime T0 = new(2026, 11, 23, 10, 0, 0);
    private const string Timeout = "downloader curl_easy_perform failed, code 28, error Timeout was reached";

    private static AnalysisResult Run(string debug) =>
        new Analyzer().AnalyzeItems(new List<SourceItem> { new("nsdebuglog.log", Encoding.UTF8.GetBytes(debug)) });

    private static void Start(StringBuilder sb, DateTime t) =>
        sb.AppendLine(L(t, "info", "main.cpp:145", "main ======= stAgentSvc 141.1.14.2843 starting ======"));

    /// <summary>Linhas de atividade a cada minuto para não haver “período sem atividade” no meio.</summary>
    private static void Keepalive(StringBuilder sb, DateTime from, int minutes)
    {
        for (var i = 0; i < minutes; i++)
            sb.AppendLine(L(from.AddMinutes(i).AddSeconds(30), "info", "tunnel.cpp:1296", "nsTunnel TLS Tunneling flow to host: achecker-acme.goskope.com, addr: 163.116.151.182:443"));
    }

    private static string Sorted(StringBuilder sb) =>
        string.Join("\n", sb.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).OrderBy(l => l, StringComparer.Ordinal)) + "\n";

    [Fact]
    public void TimeoutsRightAfterServiceStartAreInfo()
    {
        var sb = new StringBuilder();
        Start(sb, T0);
        for (var i = 0; i < 8; i++) sb.AppendLine(L(T0.AddSeconds(5 + i * 15), "warn", "nsHTTPClient.cpp:537", Timeout));
        Keepalive(sb, T0, 40);
        var r = Run(Sorted(sb));
        var f = r.Findings.First(x => x.Key == "timeout");
        Assert.Equal(Severity.Info, f.Severity);
        Assert.Equal(8, f.TransitionCount);
        Assert.StartsWith("Só aconteceu logo depois", f.Meaning);
        Assert.Equal(0, r.Count(Severity.Critical));
    }

    [Fact]
    public void SustainedTimeoutsAwayFromTransitionsStayWarningNeverCritical()
    {
        var sb = new StringBuilder();
        Start(sb, T0);
        for (var i = 0; i < 30; i++) sb.AppendLine(L(T0.AddMinutes(20 + i), "warn", "nsHTTPClient.cpp:537", Timeout));
        Keepalive(sb, T0, 60);
        var r = Run(Sorted(sb));
        var f = r.Findings.First(x => x.Key == "timeout");
        Assert.Equal(Severity.Warning, f.Severity);
        Assert.Equal(0, f.TransitionCount);
    }

    [Fact]
    public void MixedOccurrencesCountOnlyOutsideTransitions()
    {
        var sb = new StringBuilder();
        Start(sb, T0);
        for (var i = 0; i < 6; i++) sb.AppendLine(L(T0.AddSeconds(10 + i * 10), "warn", "nsHTTPClient.cpp:537", Timeout));
        sb.AppendLine(L(T0.AddMinutes(30), "warn", "nsHTTPClient.cpp:537", Timeout));
        Keepalive(sb, T0, 45);
        var r = Run(Sorted(sb));
        var f = r.Findings.First(x => x.Key == "timeout");
        Assert.Equal(6, f.TransitionCount);
        Assert.True(f.Severity >= Severity.Warning);
        Assert.NotEmpty(r.TransitionWindows);
    }

    [Fact]
    public void ReportHasNoScoreNorAvailability()
    {
        var sb = new StringBuilder();
        Start(sb, T0);
        Keepalive(sb, T0, 10);
        var md = Report.ToMarkdown(Run(Sorted(sb)));
        Assert.DoesNotContain("Experience Score", md);
        Assert.DoesNotContain("Disponibilidade", md);
        Assert.Contains("Resultado:", md);
    }

    [Fact]
    public void InactiveGapsAreRecordedAndCutFromStates()
    {
        var sb = new StringBuilder();
        Start(sb, T0);
        sb.AppendLine(L(T0.AddSeconds(5), "info", "clientStatusHandler.cpp:825", "clientStatusHandler [sessId 1] Caching client status, event: Tunnel Up, actor: System, time: 1, service: 1"));
        Keepalive(sb, T0, 10);
        Keepalive(sb, T0.AddHours(3), 10); // 3 h sem nenhuma linha: máquina suspensa
        var r = Run(Sorted(sb));
        Assert.NotEmpty(r.InactiveGaps);
        Assert.DoesNotContain(r.States, s => s.Service.Contains("Internet", StringComparison.Ordinal) && s.State == "Conectado" && s.Duration > TimeSpan.FromHours(2));
    }
}
