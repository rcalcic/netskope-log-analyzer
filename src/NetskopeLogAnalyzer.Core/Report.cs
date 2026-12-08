using System.Globalization;
using System.Text;

namespace NetskopeLogAnalyzer.Core;

public static class Report
{
    public static string SeverityLabel(Severity s) => s switch
    {
        Severity.Critical => "Crítico",
        Severity.Warning => "Atenção",
        Severity.Info => "Informativo",
        _ => "Ruído conhecido",
    };

    public static string Time(DateTime? t) => t is DateTime d ? d.ToString("dd/MM HH:mm:ss", CultureInfo.InvariantCulture) : "—";

    public static string RecencyText(int hours) => hours % 24 == 0 && hours >= 48 ? $"{hours / 24} dias" : $"{hours} h";

    public static string Verdict(AnalysisResult r)
    {
        int c = r.Count(Severity.Critical), w = r.Count(Severity.Warning);
        int hc = r.CountHistorical(Severity.Critical);
        if (c > 0) return c == 1 ? "1 problema crítico encontrado" : $"{c} problemas críticos encontrados";
        if (w > 0) return (w == 1 ? "Sem falhas críticas recentes, 1 ponto de atenção" : $"Sem falhas críticas recentes, {w} pontos de atenção");
        if (hc > 0) return "Nenhum problema recente — só falhas antigas no histórico";
        return "Nenhum problema relevante encontrado";
    }

    /// <summary>Relatório em Markdown para documentar o caso.</summary>
    public static string ToMarkdown(AnalysisResult r)
    {
        var F = r.Facts;
        var sb = new StringBuilder();
        sb.AppendLine("# Análise de logs Netskope" + (F.Host != null ? " — " + F.Host : ""));
        sb.AppendLine($"Período: {Time(r.Start)} → {Time(r.End)} | Versão: {F.Version ?? "—"} | SO: {F.OsName ?? F.Os ?? "—"} | Tenant: {F.TenantHost ?? F.TenantId ?? "—"}");
        var who = string.Join(" · ", r.Identity.Where(i => i.Label is "E-mail registrado no Netskope" or "Login no sistema operacional").Select(i => i.Value));
        if (who.Length > 0) sb.AppendLine($"Usuário: {who}");
        sb.AppendLine($"Resultado: {Verdict(r)} ({r.Count(Severity.Critical)} crítico(s), {r.Count(Severity.Warning)} de atenção, {r.Count(Severity.Info)} informativo(s), {r.Count(Severity.Noise)} ruído(s) conhecido(s)).");
        var hist = r.Findings.Count(f => f.Historical);
        if (hist > 0) sb.AppendLine($"Histórico: {hist} item(ns) só ocorreram mais de {RecencyText(r.RecencyHours)} antes de {Time(r.ReferenceTime)} e não entram no resultado.");
        if (r.Score is double sc) sb.AppendLine($"Experience Score: {sc:0}/100 ({ExperienceScore.Band(sc)}) em {r.Scores.Count} janelas de 5 min.");
        foreach (var (svc, av) in r.Availability) sb.AppendLine($"Disponibilidade {svc}: {av:0.#}% do tempo conectado.");
        if (!r.HasTelemetry) sb.AppendLine("Observação: o pacote de logs não traz séries contínuas de CPU, memória, disco e Wi-Fi (só a foto do momento da coleta).");
        if (r.ScoreMissing != null) sb.AppendLine($"Score parcial: sem dados de {r.ScoreMissing}.");
        if (r.LogUtcOffset is TimeSpan tzo) sb.AppendLine($"Horários no fuso da máquina do usuário (UTC{(tzo < TimeSpan.Zero ? "−" : "+")}{tzo.Duration():hh\\:mm}).");
        sb.AppendLine();

        if (r.Identity.Count > 0)
        {
            sb.AppendLine("## Usuário e máquina");
            foreach (var g in r.Identity.GroupBy(i => i.Group))
            {
                sb.AppendLine($"**{g.Key}**");
                foreach (var i in g) sb.AppendLine($"- {i.Label}: {i.Value.Replace("\n", "; ")} _({i.Source})_");
            }
            sb.AppendLine();
        }
        if (r.Software.Count > 0)
        {
            sb.AppendLine("## Software relevante na máquina");
            foreach (var g in r.Software.GroupBy(s => s.Category))
                sb.AppendLine($"- {g.Key}: " + string.Join("; ", g.Select(s => s.Name + (s.CpuSharePct is double c && c >= 5 ? $" ({c:0}% da CPU desde o boot)" : ""))));
            sb.AppendLine();
        }
        if (r.History is { } h)
        {
            sb.AppendLine($"## Comparado com o pacote anterior desta máquina ({Time(h.Previous.End)}, analisado em {h.Previous.AnalyzedAt:dd/MM/yyyy HH:mm})");
            foreach (var c in h.Changes) sb.AppendLine("- " + c);
            if (h.New.Count > 0) sb.AppendLine("- Novos: " + string.Join("; ", h.New));
            if (h.Resolved.Count > 0) sb.AppendLine("- Sumiram: " + string.Join("; ", h.Resolved));
            if (h.Persistent.Count > 0) sb.AppendLine("- Continuam: " + string.Join("; ", h.Persistent));
            if (h.Machine.Count > 1)
            {
                sb.AppendLine("- Análises anteriores desta máquina:");
                foreach (var e in h.Machine.Take(10))
                    sb.AppendLine($"  - logs até {Time(e.End)} · v{e.Version ?? "?"} · {e.Verdict} · {e.Packages}");
            }
            sb.AppendLine();
        }
        if (r.CaseSummary.Count > 0)
        {
            sb.AppendLine("## Resumo do caso");
            foreach (var (q, a) in r.CaseSummary) sb.AppendLine($"- **{q}** {a}");
            sb.AppendLine();
        }
        if (r.Focus.Count > 0 || r.Domain != null || r.Options.ProblemTime != null)
        {
            sb.AppendLine("## Foco da análise (relato do usuário)");
            var rel = new List<string>();
            if (r.Focus.Count > 0) rel.Add("sintomas: " + string.Join(", ", r.Focus.Select(f => f.Symptom.Label)));
            if (r.Domain != null) rel.Add("site: " + r.Domain.Domain);
            if (r.Options.ProblemTime is DateTime pt) rel.Add($"horário: {pt:dd/MM HH:mm}");
            sb.AppendLine("Relato: " + string.Join(" · ", rel) + ".");
            sb.AppendLine();
            foreach (var f in r.Focus)
            {
                sb.AppendLine($"### {f.Symptom.Label} — {f.Verdict}");
                sb.AppendLine(f.Summary);
                foreach (var c in f.Checks) sb.AppendLine($"- [{c.Status}] **{c.Name}**: {c.Detail}");
                if (f.NextSteps.Count > 0) { sb.AppendLine("Próximos passos:"); foreach (var n in f.NextSteps) sb.AppendLine("  - " + n); }
                sb.AppendLine();
            }
            if (r.Domain is DomainReport d && r.Focus.Count == 0)
            {
                sb.AppendLine($"Site {d.Domain}: {d.Lines} linha(s), {d.Tunneled} tunelada(s), {d.Bypassed} em bypass, {d.Errors} erro(s)" + (d.Exceptions.Count > 0 ? "; em exceção: " + string.Join("; ", d.Exceptions) : "") + ".");
                sb.AppendLine();
            }
        }
        if (r.Performance.Count > 0)
        {
            sb.AppendLine("## Desempenho (derivado dos logs)");
            sb.AppendLine("| Grupo | Métrica | Valor | Referência | Situação |");
            sb.AppendLine("|---|---|---|---|---|");
            foreach (var m in r.Performance) sb.AppendLine($"| {m.Group} | {m.Name} | {m.Value} | {m.Reference} | {m.Status} |");
            sb.AppendLine();
        }
        var drops = r.NpaSessions.Where(x => x.End != null).ToList();
        if (drops.Count > 0)
        {
            sb.AppendLine("## Quedas do Private Access");
            sb.AppendLine("| Queda | Motivo | POP | Voltou em |");
            sb.AppendLine("|---|---|---|---|");
            foreach (var d in drops.TakeLast(60)) sb.AppendLine($"| {Time(d.End)} | {d.EndReason} | {d.Pop ?? d.GatewayIp ?? "—"} | {(d.Downtime is TimeSpan dt ? TelemetryParser.Fmt(dt) : "—")} |");
            sb.AppendLine();
        }
        var cfg = r.Config.Where(c => c.Attention || c.Section is "Detecção on-prem" or "Steering").ToList();
        if (cfg.Count > 0)
        {
            sb.AppendLine("## Configuração relevante");
            foreach (var c in cfg) sb.AppendLine($"- {c.Section} › {c.Item}: **{c.Value}** — {c.Meaning}");
            sb.AppendLine();
        }
        NpaPolicySection(sb, r);
        if (r.Coverage.Count > 0)
        {
            sb.AppendLine("## Cobertura dos logs");
            foreach (var c in r.Coverage) sb.AppendLine($"- {c.Source}: {Time(c.First)} → {Time(c.Last)} ({TelemetryParser.Fmt(c.Span)}, {c.Lines:N0} linhas)");
            foreach (var g in r.DataGaps) sb.AppendLine("- " + g);
            sb.AppendLine();
        }

        if (r.Incidents.Count > 0)
        {
            sb.AppendLine("## Incidentes e causa raiz");
            foreach (var inc in r.Incidents)
            {
                sb.AppendLine($"### [{SeverityLabel(inc.Severity)}] {Time(inc.Start)} → {inc.End:HH:mm:ss} ({TelemetryParser.Fmt(inc.Duration)}) — {inc.Title}");
                if (inc.Impact.Length > 0) sb.AppendLine("Impacto: " + inc.Impact);
                if (inc.Causes.FirstOrDefault() is Cause c)
                {
                    sb.AppendLine($"**Causa raiz provável ({c.Confidence:0}%): {c.Title}** — {c.Evidence}");
                    sb.AppendLine("O que fazer: " + c.Recommendation);
                    foreach (var o in inc.Causes.Skip(1)) sb.AppendLine($"- Outra hipótese ({o.Confidence:0}%): {o.Title} — {o.Evidence}");
                }
                if (inc.Evidence.Count > 0)
                {
                    sb.AppendLine("```");
                    foreach (var e in inc.Evidence) sb.AppendLine($"{Time(e.Time)}  [{e.Source}]  {e.Text}");
                    sb.AppendLine("```");
                }
                sb.AppendLine();
            }
        }

        var keyMetrics = r.Series.Values.Where(x => x.Stats != null && x.Warn != null).OrderBy(x => x.Group).ThenBy(x => x.Label).ToList();
        if (keyMetrics.Count > 0)
        {
            sb.AppendLine("## Baseline");
            sb.AppendLine("| Métrica | Fonte | Mediana | p95/p5 | Pior | % em atenção |");
            sb.AppendLine("|---|---|---|---|---|---|");
            foreach (var m in keyMetrics)
            {
                var st = m.Stats!;
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"| {m.Label} | {m.Source} | {st.P50:0.#} {m.Unit} | {st.P95:0.#} {m.Unit} | {st.PeakValue:0.#} {m.Unit} ({Time(st.PeakTime)}) | {st.PctWarn:0}% |"));
            }
            sb.AppendLine();
        }

        foreach (var f in r.Findings.Where(f => f.Severity != Severity.Noise).OrderBy(f => f.Historical))
        {
            sb.AppendLine($"## [{SeverityLabel(f.Severity)}{(f.Historical ? " · histórico" : "")}] {f.Title} ({f.Count}x)");
            if (f.First != null) sb.AppendLine($"Período: {Time(f.First)} → {Time(f.Last)}");
            sb.AppendLine("O que significa: " + f.Meaning);
            sb.AppendLine("Como resolver:");
            var steps = f.Steps.Count > 0 ? f.Steps : new List<FixStep> { new(f.Action) };
            for (var i = 0; i < steps.Count; i++)
            {
                sb.AppendLine($"{i + 1}. {steps[i].Text}");
                if (steps[i].Command != null) { sb.AppendLine("```"); sb.AppendLine(steps[i].Command); sb.AppendLine("```"); }
            }
            if (f.References.Count > 0) sb.AppendLine("Referências: " + string.Join(" , ", f.References.Select(x => x.Url)));
            sb.AppendLine();
        }
        if (r.Events.Count > 0)
        {
            sb.AppendLine("## Linha do tempo (eventos)");
            foreach (var e in r.Events) sb.AppendLine($"- {Time(e.Time)} {e.Label}{(e.Detail.Length > 0 ? " (" + e.Detail + ")" : "")}");
            sb.AppendLine();
        }
        ConfigFilesSection(sb, r);
        return sb.ToString();
    }

    /// <summary>Célula de tabela Markdown: sem quebra de linha nem barra vertical.</summary>
    private static string Cell(string? s) => string.IsNullOrEmpty(s) ? "—" : s.Replace("|", "\\|", StringComparison.Ordinal).Replace("\r", " ", StringComparison.Ordinal).Replace("\n", " ", StringComparison.Ordinal);

    private static void NpaPolicySection(System.Text.StringBuilder sb, AnalysisResult r)
    {
        var p = r.NpaPolicy;
        if (p.IsEmpty && r.PolicyLists.Count == 0) return;
        sb.AppendLine("## Políticas recebidas pelo cliente");
        sb.AppendLine("As políticas de Real-time Protection (web/SaaS) ficam no tenant e não vêm no pacote; abaixo está o que o cliente recebeu.");
        sb.AppendLine();
        if (!p.IsEmpty)
        {
            sb.AppendLine("### Private Access");
            if (p.Latest is NpaBuild lb)
                sb.AppendLine($"Última montagem da política: {Time(lb.Time)}" + (lb.Incomplete ? " (incompleta no log)" : $", SRP versão {lb.Version}, {lb.Bytes.ToString("N0", new System.Globalization.CultureInfo("pt-BR"))} bytes, usuário {(lb.User.Length > 0 ? lb.User : "—")}") +
                              $" — {lb.HostRules} regra(s) de host, {lb.DomainRules} de domínio, {lb.SubnetRules} de sub-rede.");
            sb.AppendLine($"{p.Policies.Count()} política(s), {p.Apps.Count(a => a.Current)} aplicação(ões), {p.CurrentRules.Count()} regra(s) de destino; {p.Builds.Count} montagem(ns) no período" +
                          (p.Pulls.Count > 0 ? $"; {p.Pulls.Count} busca(s) da política, última com status {p.Pulls[^1].Status}" : "") + ".");
            sb.AppendLine();
            if (p.Added.Count > 0 || p.Removed.Count > 0)
            {
                sb.AppendLine($"#### Última mudança na política ({Time(p.LastChange)}, comparada com {Time(p.ChangeBefore)})");
                foreach (var x in p.Added.Take(200)) sb.AppendLine("- + " + x.Summary);
                foreach (var x in p.Removed.Take(200)) sb.AppendLine("- − " + x.Summary);
                sb.AppendLine();
            }
            if (p.Apps.Count > 0)
            {
                sb.AppendLine("#### Políticas e aplicações");
                sb.AppendLine("| Política | Aplicação | Ação | Destinos | Protocolos/portas | Publishers | DNS privado | Situação |");
                sb.AppendLine("|---|---|---|---|---|---|---|---|");
                foreach (var a in p.Apps)
                    sb.AppendLine($"| {Cell(a.Policy)} | {Cell(a.Name)} | {Cell(a.ActionText)} | {Cell(Dest(a.Destinations))} | {Cell(a.PortsText)} | {a.Publishers.Count} | {(a.PrivateDns is bool b ? (b ? "sim" : "não") : "—")} | {(a.Current ? "atual" : "removida")} |");
                sb.AppendLine();
            }
            if (p.Rules.Count > 0)
            {
                sb.AppendLine("#### Regras (destino a destino)");
                sb.AppendLine("| Política | Aplicação | Tipo | Destino | Protocolos/portas | Ação | Situação |");
                sb.AppendLine("|---|---|---|---|---|---|---|");
                foreach (var x in p.Rules.Take(5000)) sb.AppendLine($"| {Cell(x.Policy)} | {Cell(x.App)} | {x.Kind} | {Cell(x.Destination)} | {Cell(x.PortsText)} | {Cell(x.ActionText)} | {(x.Current ? "atual" : "removida")} |");
                if (p.Rules.Count > 5000) sb.AppendLine($"| … | | | +{p.Rules.Count - 5000} regras | | | |");
                sb.AppendLine();
            }
            if (p.Builds.Count > 0)
            {
                sb.AppendLine("#### Montagens da política");
                foreach (var b in p.Builds.TakeLast(50))
                    sb.AppendLine($"- {Time(b.Time)}: " + (b.Incomplete ? "incompleta no log" : $"versão {b.Version}, {b.HostRules} host / {b.DomainRules} domínio / {b.SubnetRules} sub-rede") + (b.Added + b.Removed > 0 ? $" (+{b.Added} / −{b.Removed})" : ""));
                sb.AppendLine();
            }
            if (p.Lookups.Count > 0)
            {
                sb.AppendLine("#### Destinos consultados na política");
                sb.AppendLine("| Destino | Protocolo/porta | Vezes | Último | Regra que cobre |");
                sb.AppendLine("|---|---|---|---|---|");
                foreach (var l in p.Lookups.Take(300)) sb.AppendLine($"| {Cell(l.Host)} | {l.Proto} {l.Port} | {l.Count} | {Time(l.Last)} | {Cell(LookupText(l))} |");
                sb.AppendLine();
            }
            if (p.Intercepts.Count > 0)
            {
                sb.AppendLine("#### Redes interceptadas pelo cliente para o Private Access");
                foreach (var g in p.Intercepts.Take(500)) sb.AppendLine($"- {g.Proto} {g.Network} portas {g.Ports}");
                sb.AppendLine();
            }
            if (p.Other.Count > 0)
            {
                sb.AppendLine("#### Outras linhas de política (formato não interpretado)");
                sb.AppendLine("```");
                foreach (var o in p.Other.Take(60)) sb.AppendLine($"{o.Count}x (último {Time(o.Last)}): {o.Sample}");
                sb.AppendLine("```");
                sb.AppendLine();
            }
        }
        foreach (var l in r.PolicyLists)
        {
            sb.AppendLine($"### {l.Title} ({l.Rows.Count}) — {l.Source}");
            if (l.Description.Length > 0) sb.AppendLine(l.Description);
            sb.AppendLine("| " + string.Join(" | ", l.Headers) + " |");
            sb.AppendLine("|" + string.Concat(l.Headers.Select(_ => "---|")));
            foreach (var row in l.Rows.Take(2000)) sb.AppendLine("| " + string.Join(" | ", row.Select(Cell)) + " |");
            sb.AppendLine();
        }
    }

    public static string Dest(IReadOnlyList<string> d) => d.Count <= 4 ? string.Join(", ", d) : string.Join(", ", d.Take(4)) + $" (+{d.Count - 4})";

    public static string LookupText(NpaLookup l) => l.MatchedApp ?? (l.DefaultDrop ? "nenhuma — cai na regra padrão de bloqueio" : "nenhuma regra recebida");

    private static void ConfigFilesSection(System.Text.StringBuilder sb, AnalysisResult r)
    {
        if (r.ConfigFiles.Count == 0) return;
        sb.AppendLine("## Anexo: configuração completa do pacote");
        sb.AppendLine("Todas as chaves dos arquivos de configuração. Tokens, chaves e certificados aparecem mascarados.");
        sb.AppendLine();
        foreach (var f in r.ConfigFiles)
        {
            sb.AppendLine($"### {f.Name}" + (f.Purpose.Length > 0 ? " — " + f.Purpose : ""));
            if (f.Error != null) { sb.AppendLine("Arquivo " + f.Error + "."); sb.AppendLine(); continue; }
            sb.AppendLine("| Chave | Valor |");
            sb.AppendLine("|---|---|");
            foreach (var e in f.Entries) sb.AppendLine($"| `{e.Key.Replace("`", "'", StringComparison.Ordinal)}` | {Cell(e.Value)} |");
            if (f.Truncated) sb.AppendLine($"| … | arquivo com mais de {ConfigDump.MaxEntriesPerFile:N0} chaves; o restante foi omitido |");
            sb.AppendLine();
        }
    }
}
