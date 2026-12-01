using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using NetskopeLogAnalyzer.Core;

namespace NetskopeLogAnalyzer;

/// <summary>
/// Aba Dispositivo: só o que o pacote revela de fato sobre a máquina — identificação, Netskope instalado,
/// o que estava pesando na hora da coleta, software que interage com o Netskope e os sinais de carga
/// registrados nos logs. Sem séries de CPU/Wi-Fi, que o pacote não mede continuamente.
/// </summary>
public partial class MainWindow
{
    /// <summary>Achados que dizem respeito à máquina (não à rede ou ao tenant).</summary>
    private static readonly HashSet<string> DeviceKeys = new(StringComparer.Ordinal)
    {
        "resources", "heavyproc", "perfsched", "fltqueue", "conflict", "orphan", "overlap", "sysca", "firefox", "usercert", "hibernate", "sleep", "clockskew",
    };

    private void RenderDeviceV5()
    {
        var r = _result!;
        var p = DevicePanel;
        p.Children.Clear();
        p.Children.Add(T("Dispositivo", 24, FontWeights.Bold));
        p.Children.Add(Sub("O que o pacote revela sobre a máquina: identificação, o Netskope instalado, o que estava pesando na hora em que os logs foram salvos e o software que convive com o Netskope. O pacote não mede CPU, memória nem Wi-Fi de forma contínua — os números abaixo são a foto do momento da coleta."));

        string? Id(string label) => r.Identity.FirstOrDefault(i => i.Label == label)?.Value;
        var lead = string.Join("  ·  ", new[] { Id("Hostname") ?? r.Facts.Host, Id("Sistema") ?? r.Facts.OsName, string.Join(" ", new[] { Id("Fabricante"), Id("Modelo") ?? r.Facts.Model }.Where(x => !string.IsNullOrEmpty(x))) }
            .Where(x => !string.IsNullOrWhiteSpace(x)));
        if (lead.Length > 0) p.Children.Add(T(lead, 17, FontWeights.SemiBold, margin: new Thickness(0, 0, 0, 6)));

        // ---------- pontos de atenção
        p.Children.Add(H2("Pontos de atenção na máquina", new Thickness(0, 10, 0, 6)));
        var issues = r.Findings.Where(f => f.Severity <= Severity.Warning && !f.Historical && (DeviceKeys.Contains(f.Key) || f.Category == "Dispositivo"))
            .OrderBy(f => f.Severity).ToList();
        if (issues.Count == 0)
            p.Children.Add(Notice("Nada fora do normal na máquina: sem consumo alto de CPU ou memória na foto do pacote, sem VPN concorrente e sem sinais de máquina sobrecarregada nos logs.", Green, GreenBg));
        foreach (var f in issues)
        {
            var (fg, bg) = SevColors(f.Severity);
            var sp = new StackPanel();
            var head = new WrapPanel();
            head.Children.Add(Pill(Report.SeverityLabel(f.Severity), fg, bg));
            head.Children.Add(T(f.Title, 15, FontWeights.SemiBold, margin: new Thickness(8, 0, 0, 0)));
            sp.Children.Add(head);
            sp.Children.Add(T(FirstSentences(f.Meaning, 2), 13, fg: Mute, margin: new Thickness(0, 6, 0, 0)));
            var go = new Button { Content = "Ver como resolver", Style = (Style)FindResource("Small"), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 8, 0, 0) };
            var target = f;
            go.Click += (_, _) => { _filter = "problems"; RenderFilters(); RenderFindings(target); Tabs.SelectedItem = TabFindings; };
            sp.Children.Add(go);
            p.Children.Add(Card(sp, new Thickness(0, 0, 0, 8)));
        }

        // ---------- identificação + Netskope
        var machine = r.Identity.Where(i => i.Group == IdentityCollector.Machine).ToList();
        var ns = r.Identity.Where(i => i.Group == IdentityCollector.Netskope).ToList();
        if (machine.Count + ns.Count > 0)
        {
            var grid = new UniformGrid { Columns = ActualWidth > 1100 && machine.Count > 0 && ns.Count > 0 ? 2 : 1, Margin = new Thickness(0, 18, 0, 0) };
            if (machine.Count > 0) grid.Children.Add(Card(KeyValues("Máquina", machine), new Thickness(0, 0, 10, 10)));
            if (ns.Count > 0) grid.Children.Add(Card(KeyValues("Netskope Client nesta máquina", ns), new Thickness(0, 0, 10, 10)));
            p.Children.Add(grid);
        }

        // ---------- recursos na hora da coleta
        var res = r.Performance.Where(m => m.Group == TacInsights.ResourceGroup).ToList();
        if (res.Count > 0)
        {
            p.Children.Add(H2("Recursos na hora da coleta"));
            var snap = r.Snapshots.Where(s => s.Processes.Count > 0).OrderByDescending(s => s.Processes.Count).FirstOrDefault();
            p.Children.Add(Sub("Tirado da lista de processos e da memória gravadas no pacote" + (snap?.Time is DateTime t ? $" ({Tm(t)})" : "") + ". “CPU desde o boot” mostra quem consumiu processador ao longo de todo o tempo ligado — o mais próximo de uma média que o pacote permite."));
            p.Children.Add(Table(new[] { "Recurso", "Valor", "Referência", "Situação" },
                res.Select(m => new[] { m.Name, m.Value, m.Reference, m.Status }), new double[] { 260, 0, 140, 100 }));
        }

        // ---------- processos que mais pesam
        var ps = r.Snapshots.Where(s => s.Processes.Count > 0).OrderByDescending(s => s.Processes.Count).FirstOrDefault();
        if (ps != null)
        {
            var total = ps.CpuTimeTotalSec;
            var byCpu = total > 0;
            var top = ps.Processes.Where(x => !x.Name.StartsWith('[') && (x.CpuTimeSec > 0 || x.MemMb > 0 || x.CpuPct > 0))
                .OrderByDescending(x => byCpu ? x.CpuTimeSec : x.CpuPct).ThenByDescending(x => x.MemMb).Take(10).ToList();
            var topMem = ps.Processes.OrderByDescending(x => x.MemMb).Take(5).Where(x => x.MemMb > 0 && !top.Contains(x));
            top.AddRange(topMem);
            if (top.Count > 0)
            {
                p.Children.Add(H2("Processos que mais pesam"));
                p.Children.Add(Sub(byCpu ? "Ordenados pela fatia de todo o tempo de CPU usado desde o boot; os maiores consumidores de memória entram no fim da lista." : "Foto da lista de processos: CPU e memória no momento da coleta."));
                p.Children.Add(Table(new[] { "Processo", byCpu ? "CPU desde o boot" : "CPU %", "Memória", "Instâncias" },
                    top.Select(x => new[]
                    {
                        x.Name.TrimEnd(':'),
                        byCpu ? (x.CpuTimeSec > 0 ? $"{100 * x.CpuTimeSec / total:0.#}% do total" : "—") : N(x.CpuPct),
                        x.MemMb >= 1024 ? $"{x.MemMb / 1024:0.0} GB" : $"{x.MemMb:0} MB",
                        x.Instances.ToString(CultureInfo.InvariantCulture),
                    }), new double[] { 0, 170, 120, 100 }));
            }
        }

        // ---------- software relevante
        if (r.Software.Count > 0)
        {
            p.Children.Add(H2("Software que convive com o Netskope"));
            p.Children.Add(Sub("Reconhecido pela lista de processos do pacote. Agentes de segurança, outras VPNs e contêineres são as causas mais comuns de conflito com o Netskope Client."));
            p.Children.Add(Table(new[] { "Tipo", "Software", "Processos", "Memória", "CPU desde o boot", "O que considerar" },
                r.Software.OrderBy(sw => CategoryOrder(sw.Category)).Select(sw => new[]
                {
                    sw.Category, sw.Name, sw.Processes + (sw.Instances > 1 ? $" ({sw.Instances})" : ""),
                    sw.MemMb >= 1024 ? $"{sw.MemMb / 1024:0.0} GB" : sw.MemMb > 0 ? $"{sw.MemMb:0} MB" : "—",
                    sw.CpuSharePct is double c ? $"{c:0.#}%" : "—", sw.Note,
                }), new double[] { 170, 170, 190, 90, 120, 0 }));
        }
        else if (ps is null)
            p.Children.Add(Notice("O pacote não trouxe a lista de processos, então não dá para ver o que estava rodando na máquina.", AmberText, AmberBg));

        // ---------- discos e uptime vêm na tabela de recursos; nada de séries contínuas aqui.
        if (r.HasTelemetry)
            p.Children.Add(Sub("Há telemetria contínua (JSONL) neste pacote: as séries de CPU, memória e Wi-Fi entram no Experience Score, na aba Experiência e desempenho."));
    }

    private static int CategoryOrder(string c) => c switch
    {
        SoftwareCatalog.Security => 0, SoftwareCatalog.Vpn => 1, SoftwareCatalog.Containers => 2, SoftwareCatalog.Management => 3,
        SoftwareCatalog.RemoteAccess => 4, SoftwareCatalog.Collab => 5, _ => 6,
    };

    private static string FirstSentences(string text, int n)
    {
        var parts = System.Text.RegularExpressions.Regex.Split(text, @"(?<=[.!?])\s+");
        return string.Join(" ", parts.Take(n));
    }

    private UIElement KeyValues(string title, IEnumerable<IdentityItem> items)
    {
        var sp = new StackPanel();
        sp.Children.Add(T(title, 15, FontWeights.Bold, margin: new Thickness(0, 0, 0, 6)));
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(200) });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var row = 0;
        foreach (var i in items)
        {
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var l = T(i.Label, 13, fg: Mute, margin: new Thickness(0, 3, 12, 3));
            var v = T(i.Value, 13, FontWeights.SemiBold, margin: new Thickness(0, 3, 0, 3));
            v.ToolTip = "Fonte: " + i.Source;
            Grid.SetRow(l, row); Grid.SetRow(v, row); Grid.SetColumn(v, 1);
            g.Children.Add(l); g.Children.Add(v);
            row++;
        }
        sp.Children.Add(g);
        return sp;
    }
}
