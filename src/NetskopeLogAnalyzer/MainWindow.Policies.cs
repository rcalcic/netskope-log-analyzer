using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using NetskopeLogAnalyzer.Core;

namespace NetskopeLogAnalyzer;

/// <summary>
/// Política do Private Access recebida pelo cliente (seção Private Access) e todas as chaves de todos os
/// arquivos de configuração (seção Configuração), cada uma com sua busca.
/// </summary>
public partial class MainWindow
{
    /// <summary>Campo de busca + corpo que é remontado a cada busca (com atraso de 300 ms).</summary>
    private void SearchRegion(StackPanel p, string hint, Action<StackPanel, string> render)
    {
        var box = new TextBox { Padding = new Thickness(8, 6, 8, 6), FontSize = 14, MaxLength = 200, Margin = new Thickness(0, 0, 0, 4), Width = 420, HorizontalAlignment = HorizontalAlignment.Left, ToolTip = hint };
        var body = new StackPanel();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(300) };
        timer.Tick += (_, _) => { timer.Stop(); body.Children.Clear(); render(body, box.Text.Trim()); };
        box.TextChanged += (_, _) => { timer.Stop(); timer.Start(); };
        var line = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 6, 0, 8) };
        line.Children.Add(T("Buscar  ", 13, FontWeights.SemiBold, Mute, new Thickness(0, 7, 0, 0), wrap: false));
        line.Children.Add(box);
        line.Children.Add(T("  " + hint, 12, fg: Mute, margin: new Thickness(0, 8, 0, 0), wrap: false));
        p.Children.Add(line);
        p.Children.Add(body);
        render(body, "");
    }

    private void RenderNpaPolicy(StackPanel p)
    {
        var np = _result!.NpaPolicy;
        p.Children.Add(H2("Regras recebidas"));
        p.Children.Add(Sub("A política do Private Access como o cliente montou: políticas do tenant, aplicações, destinos, portas, ação e publishers. Vale a montagem mais recente do log."));
        if (np.IsEmpty)
        {
            p.Children.Add(Notice("O npadebuglog não registrou nenhuma montagem da política (o usuário pode não usar Private Access ou o log não cobre uma atualização da política).", Mute, Soft));
            return;
        }
        SearchRegion(p, "política, aplicação, host, IP, rede ou porta", (b, q) => RenderNpaPolicyBody(b, q));
    }

    private void RenderNpaPolicyBody(StackPanel b, string q)
    {
        var r = _result!;
        var filtering = q.Length > 0;
        bool M(params string?[] xs) => !filtering || xs.Any(x => x != null && x.Contains(q, StringComparison.OrdinalIgnoreCase));
        bool RuleM(NpaRule x) => M(x.Policy, x.App, x.Destination, x.Kind, x.PortsText, x.Action, x.ActionText);
        string Of(int shown, int total) => filtering && shown != total ? $"{shown:N0} de {total:N0}" : total.ToString("N0", Br);
        var np = r.NpaPolicy;
        if (np.Latest is NpaBuild lb)
            b.Children.Add(T($"Última montagem: {Tm(lb.Time)}" + (lb.Incomplete ? " (incompleta no log)" : $" · SRP versão {lb.Version} · {lb.Bytes.ToString("N0", Br)} bytes" + (lb.User.Length > 0 ? $" · usuário {lb.User}" : ""))
                             + $" · {lb.HostRules:N0} regras de host, {lb.DomainRules:N0} de domínio, {lb.SubnetRules:N0} de sub-rede · {np.Builds.Count} montagem(ns) no período do log.", 14, FontWeights.SemiBold, margin: new Thickness(0, 0, 0, 8)));
        if (np.Pulls.Count > 0 && np.Pulls[^1].Status != 1)
            b.Children.Add(Notice($"A última busca da política ({Tm(np.Pulls[^1].Time)}) retornou status {np.Pulls[^1].Status} (1 = sucesso): o cliente pode estar com a política desatualizada.", AmberText, AmberBg));

        // última mudança
        if (np.LastChange is DateTime lc)
        {
            var add = np.Added.Where(RuleM).ToList();
            var rem = np.Removed.Where(RuleM).ToList();
            if (add.Count + rem.Count > 0)
                b.Children.Add(Fold($"Última mudança na política: {Tm(lc)}", $"{np.Added.Count} regra(s) incluída(s) e {np.Removed.Count} removida(s) em relação à montagem de {Tm(np.ChangeBefore ?? lc)}", true,
                    () => Table(new[] { "Mudança", "Política", "Aplicação", "Destino", "Protocolos/portas", "Ação" },
                        add.Select(x => new[] { "+ incluída", x.Policy, x.App, x.Destination, x.PortsText, x.ActionText })
                           .Concat(rem.Select(x => new[] { "− removida", x.Policy, x.App, x.Destination, x.PortsText, x.ActionText })),
                        new double[] { 100, 0, 0, 200, 0, 150 }, max: 1000)));
        }

        // políticas e aplicações
        var apps = np.Apps.Where(a => a.Current && (M(a.Policy, a.Name, a.PortsText, a.ActionText) || np.CurrentRules.Any(x => x.Policy == a.Policy && x.App == a.Name && RuleM(x)))).ToList();
        b.Children.Add(H4($"Políticas e aplicações ({Of(apps.Count, np.Apps.Count(a => a.Current))})"));
        b.Children.Add(Table(new[] { "Política", "Aplicação", "Ação", "Destinos", "Protocolos/portas", "Publishers", "DNS privado" },
            apps.Select(a => new[] { a.Policy.Length > 0 ? a.Policy : "—", a.Name.Length > 0 ? a.Name : "—", a.ActionText, $"{a.Destinations.Count}: {Report.Dest(a.Destinations)}", a.PortsText, a.Publishers.Count.ToString(Br), a.PrivateDns is bool d ? (d ? "sim" : "não") : "—" }),
            new double[] { 0, 0, 150, 0, 0, 80, 80 }, max: 2000));

        // regras destino a destino, por política
        var cur = np.CurrentRules.Where(RuleM).ToList();
        b.Children.Add(H4($"Regras destino a destino ({Of(cur.Count, np.CurrentRules.Count())}) — clique na política"));
        foreach (var g in cur.GroupBy(x => x.Policy.Length > 0 ? x.Policy : "(sem nome de política)").Take(500))
        {
            var list = g.ToList();
            var kinds = string.Join(", ", list.GroupBy(x => x.Kind).Select(k => $"{k.Count()} {k.Key.ToLowerInvariant()}"));
            b.Children.Add(Fold(g.Key, $"{list.Count} destino(s) · {kinds} · {string.Join(", ", list.Select(x => x.ActionText).Distinct())}", filtering && list.Count <= 200,
                () => Table(new[] { "Aplicação", "Tipo", "Destino", "Protocolos/portas", "Ação", "Publishers", "DNS privado" },
                    list.Select(x => new[] { x.App, x.Kind, x.Destination, x.PortsText, x.ActionText, x.Publishers.Count.ToString(Br), x.PrivateDns is bool d ? (d ? "sim" : "não") : "—" }),
                    new double[] { 0, 80, 200, 0, 150, 80, 80 }, max: 3000)));
        }
        if (np.CurrentRules.Any(x => x.PortsTruncated))
            b.Children.Add(Sub("Regras com muitas portas: o cliente registra no log só as 20 primeiras; a quantidade total aparece entre parênteses."));

        var old = np.Rules.Where(x => !x.Current && RuleM(x)).ToList();
        if (old.Count > 0)
            b.Children.Add(Fold($"Regras que existiam em montagens anteriores ({old.Count:N0})", "Removidas ou alteradas no tenant durante o período do log", filtering && old.Count <= 200,
                () => Table(new[] { "Política", "Aplicação", "Destino", "Protocolos/portas", "Ação", "Visto em" },
                    old.Select(x => new[] { x.Policy, x.App, x.Destination, x.PortsText, x.ActionText, x.Time is DateTime t ? Tm(t) : "—" }), new double[] { 0, 0, 200, 0, 150, 130 }, max: 2000)));

        if (!filtering && np.Builds.Count > 0)
            b.Children.Add(Fold($"Montagens da política ({np.Builds.Count})", "Quando o cliente remontou a política e o que mudou em cada vez", false,
                () => Table(new[] { "Quando", "Versão", "Host", "Domínio", "Sub-rede", "Tamanho", "Mudanças" },
                    np.Builds.AsEnumerable().Reverse().Select(x => new[] { Tm(x.Time), x.Incomplete ? "incompleta" : x.Version.ToString(Br), x.HostRules.ToString("N0", Br), x.DomainRules.ToString("N0", Br), x.SubnetRules.ToString("N0", Br),
                        x.Bytes > 0 ? x.Bytes.ToString("N0", Br) + " B" : "—", x.Added + x.Removed > 0 ? $"+{x.Added} / −{x.Removed}" : "—" }),
                    new double[] { 140, 80, 80, 80, 80, 110, 0 }, max: 500)));

        var lookups = np.Lookups.Where(l => M(l.Host, $"{l.Proto} {l.Port}", Report.LookupText(l))).OrderBy(l => l.MatchedApp is null ? 0 : l.MatchedApp.StartsWith("talvez", StringComparison.Ordinal) ? 1 : 2).ThenByDescending(l => l.Count).ToList();
        if (np.Lookups.Count > 0)
        {
            var none = np.Lookups.Count(l => l.MatchedApp is null);
            b.Children.Add(Fold($"Destinos que o usuário acessou pelo Private Access ({Of(lookups.Count, np.Lookups.Count)})",
                none > 0 ? $"{none} destino(s) sem regra que os cubra — o acesso cai na regra padrão (bloqueio)" : "Todos cobertos por alguma regra", filtering || none > 0,
                () => Table(new[] { "Destino", "Protocolo/porta", "Vezes", "Primeira", "Última", "Regra que cobre" },
                    lookups.Select(l => new[] { l.Host, $"{l.Proto} {l.Port}", l.Count.ToString("N0", Br), Tm(l.First), Tm(l.Last), (l.MatchedApp is null ? "⚠ " : "") + Report.LookupText(l) }),
                    new double[] { 0, 120, 70, 130, 130, 0 }, max: 1500)));
        }
        var ic = np.Intercepts.Where(i => M(i.Network, i.Proto, i.Ports)).ToList();
        if (ic.Count > 0)
            b.Children.Add(Fold($"Redes interceptadas pelo cliente para o Private Access ({Of(ic.Count, np.Intercepts.Count)})", "Configuração mais recente do serviço (nsdebuglog, npaConfigHandler)", filtering && ic.Count <= 200,
                () => Table(new[] { "Protocolo", "Rede", "Portas", "Configurado em" }, ic.Select(i => new[] { i.Proto, i.Network, i.Ports, i.Last == default ? "—" : Tm(i.Last) }), new double[] { 90, 200, 0, 140 }, max: 3000)));
        var dns = np.TunnelDns.Where(k => M(k.Key)).OrderByDescending(k => k.Value).ToList();
        if (dns.Count > 0)
        {
            b.Children.Add(H4($"Nomes resolvidos pelo túnel ({dns.Count})"));
            b.Children.Add(T(string.Join(", ", dns.Take(300).Select(k => $"{k.Key} ({k.Value:N0})")), 13, margin: new Thickness(0, 0, 0, 10)));
        }
        var other = np.Other.Where(o => M(o.Sample)).ToList();
        if (other.Count > 0)
            b.Children.Add(Fold($"Outras linhas de política ({other.Count}) — formato ainda não interpretado", "", false, () => new TextBox
            {
                Text = string.Join(Environment.NewLine, other.Take(200).Select(o => $"{o.Count}x  último {Tm(o.Last)}  {o.Sample}")),
                IsReadOnly = true, FontFamily = Mono, FontSize = 12, Background = Soft, BorderBrush = LineBrush, Padding = new Thickness(8), MaxHeight = 260,
                TextWrapping = TextWrapping.NoWrap, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            }));
    }

    private void RenderConfigFiles(StackPanel p)
    {
        var r = _result!;
        p.Children.Add(H2("Todos os arquivos de configuração"));
        p.Children.Add(Sub("Cada chave de cada arquivo, exatamente como o cliente recebeu. Tokens, chaves e certificados aparecem mascarados."));
        if (r.ConfigFiles.Count == 0) { p.Children.Add(Notice("O pacote não traz arquivos de configuração.", Mute, Soft)); return; }
        SearchRegion(p, "chave ou valor (ex.: failClose, 10.1.1.140)", (b, q) =>
        {
            var filtering = q.Length > 0;
            bool M(params string?[] xs) => !filtering || xs.Any(x => x != null && x.Contains(q, StringComparison.OrdinalIgnoreCase));
            var shown = 0;
            foreach (var f in r.ConfigFiles)
            {
                var entries = !filtering || M(f.Name) ? f.Entries : f.Entries.Where(e => M(e.Key, e.Value)).ToList();
                if (filtering && entries.Count == 0 && !M(f.Name)) continue;
                shown++;
                var count = f.Error ?? (filtering && entries.Count != f.Entries.Count ? $"{entries.Count} de {f.Entries.Count} chave(s)" : $"{f.Entries.Count} chave(s)") + (f.Truncated ? " (truncado)" : "");
                var list = entries;
                b.Children.Add(Fold($"{f.Name}  ·  {count}", f.Purpose, filtering && entries.Count <= 300,
                    () => f.Error != null ? Notice("Arquivo " + f.Error + ".", AmberText, AmberBg) : Table(new[] { "Chave", "Valor" }, list.Select(e => new[] { e.Key, e.Value }), new double[] { 420, 0 }, max: 3000)));
            }
            if (shown == 0) b.Children.Add(Notice($"Nenhum arquivo de configuração contém “{q}”.", Mute, Soft));
        });
    }
}
