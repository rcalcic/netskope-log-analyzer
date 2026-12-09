namespace NetskopeLogAnalyzer.Core;

/// <summary>
/// Ajusta a gravidade ao que de fato afetou o usuário. Falhas de comunicação, DNS e quedas curtas acontecem em
/// toda máquina logo depois de ligar, voltar da suspensão, trocar de rede ou reiniciar o serviço — validado em
/// dezenas de pacotes reais, inclusive de máquinas sem queixa. Ocorrências nessas transições não contam para a
/// gravidade nem para os incidentes; o achado continua listado, como informativo, quando só acontece nelas.
/// </summary>
public static class Calibration
{
    /// <summary>Achados de falha transitória (rede, tenant, túnel), recalibrados pelas transições.</summary>
    public static readonly HashSet<string> TransientKeys = new(StringComparer.Ordinal)
    {
        "timeout", "dns", "conn", "http", "cfgdl", "restapi", "bypasscat", "gslb", "tundown", "npagw", "ssl", "recvfail", "clientstatus", "dem", "npanotready", "dtls",
    };

    /// <summary>
    /// Falhas do canal de controle (configuração, status, GSLB, DEM, API, DNS do próprio cliente): não derrubam a
    /// navegação nem o Private Access por si só, então ficam no máximo como atenção.
    /// </summary>
    public static readonly HashSet<string> ControlPlaneKeys = new(StringComparer.Ordinal)
    {
        "timeout", "dns", "conn", "http", "cfgdl", "restapi", "bypasscat", "gslb", "clientstatus", "dem", "recvfail",
    };

    private static readonly TimeSpan Before = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan After = TimeSpan.FromMinutes(3);

    private static readonly string[] TransitionLabels =
    {
        "Serviço iniciado", "Serviço parado", "Change in network", "IP de saída mudou", "Desabilitado pelo usuário", "Habilitado pelo usuário",
        "Desabilitado pelo admin", "System power-up", "System shutdown", "Coleta de logs", "Registrado",
    };

    /// <summary>Janelas de transição: ligar, retomar da suspensão, trocar de rede, reiniciar o serviço, (des)habilitar.</summary>
    public static List<(DateTime From, DateTime To)> Windows(AnalysisResult r)
    {
        var w = new List<(DateTime, DateTime)>();
        foreach (var e in r.Events)
            if (TransitionLabels.Contains(e.Label) || e.Label.StartsWith("Local: ", StringComparison.Ordinal) || e.Label.Contains("Modern Standby", StringComparison.OrdinalIgnoreCase)
                || e.Detail.Contains("Modern Standby", StringComparison.OrdinalIgnoreCase))
                w.Add((e.Time - Before, e.Time + After));
        // mudança de rede o tempo todo (interfaces virtuais subindo e descendo) é o próprio problema, não transição
        var span = r.NetChanges.Count > 1 ? r.NetChanges.Max() - r.NetChanges.Min() : TimeSpan.Zero;
        var churn = span.TotalHours > 0 && r.NetChanges.Count / Math.Max(1, span.TotalHours) > 6;
        if (!churn) foreach (var t in r.NetChanges) w.Add((t - Before, t + After));
        foreach (var (a, b) in r.InactiveGaps) w.Add((a - TimeSpan.FromMinutes(2), b + After));
        w.Sort((x, y) => x.Item1.CompareTo(y.Item1));
        // une as sobrepostas
        var merged = new List<(DateTime From, DateTime To)>();
        foreach (var (a, b) in w)
        {
            if (merged.Count > 0 && a <= merged[^1].To) { if (b > merged[^1].To) merged[^1] = (merged[^1].From, b); }
            else merged.Add((a, b));
        }
        return merged;
    }

    public static bool InWindow(List<(DateTime From, DateTime To)> w, DateTime t)
    {
        int lo = 0, hi = w.Count - 1;
        while (lo <= hi)
        {
            var mid = (lo + hi) / 2;
            if (t < w[mid].From) hi = mid - 1;
            else if (t > w[mid].To) lo = mid + 1;
            else return true;
        }
        return false;
    }

    public static void Apply(AnalysisResult r)
    {
        foreach (var f in r.Findings.Where(f => ControlPlaneKeys.Contains(f.Key) && f.Severity == Severity.Critical)) f.Severity = Severity.Warning;
        var w = Windows(r);
        r.TransitionWindows.Clear();
        r.TransitionWindows.AddRange(w);
        CutInternetStates(r);
        if (w.Count > 0) Transitions(r, w);
        Sporadic(r);
        // as quedas do gateway já estão resumidas (com motivo e tempo de volta) em “Private Access caiu N vezes”
        if (r.Findings.FirstOrDefault(f => f.Key == "npadrops" && f.Severity <= Severity.Warning) is Finding drops)
            foreach (var f in r.Findings.Where(f => f.Key == "npagw" && f.Severity <= Severity.Warning))
            {
                f.Severity = Severity.Info;
                f.Meaning = $"Detalhe das quedas resumidas em “{drops.Title}”. " + f.Meaning;
            }
        r.Findings.Sort((a, b) => a.Severity != b.Severity ? a.Severity.CompareTo(b.Severity) : b.Count.CompareTo(a.Count));
    }

    /// <summary>Horas em que a máquina estava ativa (período dos logs menos suspensão/desligamento).</summary>
    public static double ActiveHours(AnalysisResult r)
    {
        if (r.Start is not DateTime a || r.End is not DateTime b || b <= a) return 0;
        var off = r.InactiveGaps.Sum(g => Math.Max(0, ((g.End > b ? b : g.End) - (g.Start < a ? a : g.Start)).TotalHours));
        return Math.Max(0, (b - a).TotalHours - off);
    }

    /// <summary>
    /// Falhas do canal de controle (configuração, API, DNS, GSLB) raras e sem rajada ao longo de dias de log são o
    /// cliente repetindo sozinho: viram informativo. Rajada (10+ em 10 min) ou frequência de 1+ por hora ativa mantém atenção.
    /// </summary>
    private static void Sporadic(AnalysisResult r)
    {
        var hours = ActiveHours(r);
        if (hours < 6) return; // pacote curto: não dá para dizer que é raro
        foreach (var f in r.Findings.Where(f => ControlPlaneKeys.Contains(f.Key) && f.Severity == Severity.Warning && f.Times.Count > 0))
        {
            var n = f.TransitionCount > 0 ? Math.Max(f.Times.Count, f.Count - f.TransitionCount) : f.Count;
            var times = f.Times.OrderBy(t => t).ToList();
            var burst = 0;
            for (int i = 0, j = 0; i < times.Count; i++)
            {
                while (times[i] - times[j] > TimeSpan.FromMinutes(10)) j++;
                burst = Math.Max(burst, i - j + 1);
            }
            var perHour = n / hours;
            if (perHour >= 1 || burst >= 10) continue;
            f.Severity = Severity.Info;
            var perDay = perHour * 24;
            f.Meaning = $"Esporádico: cerca de {n} vez(es) em {Hours(hours)} de máquina ativa (≈{perDay:0.#} por dia), sem rajadas — o cliente tenta de novo sozinho. Só investigue se coincidir com o horário do problema. " + f.Meaning;
        }
    }

    private static string Hours(double h) => h >= 48 ? $"{h / 24:0.#} dias" : $"{h:0} h";

    private static void Transitions(AnalysisResult r, List<(DateTime From, DateTime To)> w)
    {
        foreach (var f in r.Findings.Where(f => TransientKeys.Contains(f.Key) && f.Severity != Severity.Noise && f.Times.Count > 0))
        {
            var outside = f.Times.Where(t => !InWindow(w, t)).ToList();
            var inside = f.Times.Count - outside.Count;
            if (inside == 0) continue;
            f.TransitionCount = inside;
            f.Times.Clear();
            f.Times.AddRange(outside);
            var rule = KnowledgeBase.Rules.FirstOrDefault(x => x.Id == f.Key);
            if (outside.Count == 0)
            {
                f.Severity = Severity.Info;
                f.Meaning = "Só aconteceu logo depois de ligar, voltar da suspensão, trocar de rede ou reiniciar o serviço — comportamento esperado enquanto a rede sobe. " + f.Meaning;
                continue;
            }
            // proporcional ao que sobrou fora das transições
            var share = (double)outside.Count / Math.Max(1, outside.Count + inside);
            var est = Math.Max(1, (int)Math.Round(f.Count * share));
            var sev = rule?.SeverityFor(est) ?? f.Severity;
            if (sev < f.Severity) sev = f.Severity; // nunca aumenta a gravidade
            // crítico só com ocorrência recorrente fora das transições
            if (sev == Severity.Critical && (outside.Count < 10 || outside.Max() - outside.Min() < TimeSpan.FromMinutes(10))) sev = Severity.Warning;
            f.Severity = sev;
        }
    }

    /// <summary>Períodos em que a máquina estava suspensa ou desligada não contam como túnel fora do ar.</summary>
    private static void CutInternetStates(AnalysisResult r)
    {
        if (r.InactiveGaps.Count == 0) return;
        var internet = r.States.Where(s => s.Service == "Internet").ToList();
        if (internet.Count == 0) return;
        var cut = new List<StateInterval>();
        foreach (var st in internet)
        {
            var pieces = new List<(DateTime A, DateTime B)> { (st.Start, st.End) };
            foreach (var g in r.InactiveGaps)
                pieces = pieces.SelectMany(p =>
                {
                    if (g.End <= p.A || g.Start >= p.B) return new[] { p };
                    var res = new List<(DateTime A, DateTime B)>();
                    if (g.Start > p.A) res.Add((p.A, g.Start));
                    if (g.End < p.B) res.Add((g.End, p.B));
                    return res.ToArray();
                }).ToList();
            cut.AddRange(pieces.Where(p => p.B > p.A).Select(p => st with { Start = p.A, End = p.B }));
        }
        var first = internet.Min(s => s.Start);
        var last = internet.Max(s => s.End);
        foreach (var g in r.InactiveGaps.Where(g => g.End > first && g.Start < last))
            cut.Add(new StateInterval("Internet", "Sem atividade (suspensa/desligada)", g.Start < first ? first : g.Start, g.End > last ? last : g.End));
        r.States.RemoveAll(s => s.Service == "Internet");
        r.States.AddRange(cut.OrderBy(s => s.Start));
    }
}
