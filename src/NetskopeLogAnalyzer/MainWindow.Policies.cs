using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using NetskopeLogAnalyzer.Core;

namespace NetskopeLogAnalyzer;

/// <summary>
/// Aba Políticas: tudo o que o tenant entregou ao cliente — regras do Private Access (política SRP), steering,
/// exceções, bypass, client config e todas as chaves de todos os arquivos de configuração, com busca.
/// </summary>
public partial class MainWindow
{
    private readonly DispatcherTimer _polTimer = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private bool _polTimerHooked;
    private TextBox? _polBox;
    private StackPanel? _polBody;

    private void RenderPolicies()
    {
        var r = _result!;
        var p = PoliciesPanel;
        p.Children.Clear();
        var np = r.NpaPolicy;
        TabPolicies.Header = np.CurrentRules.Any() ? $"Políticas ({np.Policies.Count()})" : "Políticas";
        p.Children.Add(T("Políticas recebidas pelo cliente", 24, FontWeights.Bold));
        p.Children.Add(Sub("O que o tenant entregou a esta máquina/usuário: regras do Private Access, steering, exceções, bypass e a configuração do cliente. " +
                           "As políticas de Real-time Protection (web/SaaS) ficam no tenant e são aplicadas na nuvem — não vêm no pacote do cliente."));

        // resumo em cartões
        var cards = new WrapPanel { Margin = new Thickness(0, 4, 0, 6) };
        void Stat(string title, string value, string detail)
        {
            var s = new StackPanel { Width = 250 };
            s.Children.Add(T(title, 12.5, FontWeights.SemiBold, Mute));
            s.Children.Add(T(value, 20, FontWeights.Bold, margin: new Thickness(0, 2, 0, 2)));
            if (detail.Length > 0) s.Children.Add(T(detail, 12.5, fg: Mute));
            cards.Children.Add(Card(s, new Thickness(0, 0, 12, 12)));
        }
        var lb = np.Latest;
        Stat("Private Access", np.CurrentRules.Any() ? $"{np.Policies.Count()} políticas · {np.CurrentRules.Count():N0} regras" : "sem regras no log",
            lb != null ? $"última montagem {Tm(lb.Time)}" + (lb.User.Length > 0 ? $"\n{lb.User}" : "") : "");
        string? Key(string file, string key) => r.ConfigFiles.FirstOrDefault(f => f.Name.Equals(file, StringComparison.OrdinalIgnoreCase))?.Entries.FirstOrDefault(e => e.Key == key)?.Value;
        Stat("Steering", Key("nssteering.json", "steering_config_name") ?? "—", Key("nssteering.json", "traffic_mode") is { } tm ? "tráfego: " + tm : "");
        Stat("Client config", Key("nsconfig.json", "clientConfig.configurationName") ?? "—", Key("nsconfig.json", "nsgw.host") ?? "");
        var exc = r.PolicyLists.Where(l => l.Title.StartsWith("Exceções", StringComparison.Ordinal)).Sum(l => l.Rows.Count);
        Stat("Exceções do steering", exc.ToString("N0", Br), "domínios, IPs e redes fora do túnel");
        p.Children.Add(cards);

        if (!_polTimerHooked)
        {
            _polTimerHooked = true;
            _polTimer.Tick += (_, _) => { _polTimer.Stop(); RenderPoliciesBody(); };
        }
        p.Children.Add(T("Buscar", 13, FontWeights.SemiBold, Mute, new Thickness(0, 6, 0, 4)));
        _polBox = new TextBox { Padding = new Thickness(8, 6, 8, 6), FontSize = 14, MaxLength = 200, Margin = new Thickness(0, 0, 0, 8), ToolTip = "Nome de política ou aplicação, host, IP, rede, porta, domínio ou chave de configuração" };
        _polBox.TextChanged += (_, _) => { _polTimer.Stop(); _polTimer.Start(); };
        p.Children.Add(_polBox);
        p.Children.Add(Sub("Filtra tudo abaixo (ex.: SUPORTE, 10.1.1.140, 3389, *.apple.com, failClose)."));
        _polBody = new StackPanel();
        p.Children.Add(_polBody);
        RenderPoliciesBody();
    }

    private Expander Fold(string title, string detail, bool open, Func<UIElement> build)
    {
        var head = new StackPanel();
        head.Children.Add(T(title, 15, FontWeights.SemiBold));
        if (detail.Length > 0) head.Children.Add(T(detail, 12.5, fg: Mute));
        var exp = new Expander { Header = head, Margin = new Thickness(0, 0, 0, 8), Foreground = Ink };
        void Build() { if (exp.Content == null) exp.Content = new Border { Margin = new Thickness(0, 6, 0, 0), Child = build() }; }
        exp.Expanded += (_, _) => Build();
        if (open) { exp.IsExpanded = true; Build(); }
        return exp;
    }

    private void RenderPoliciesBody()
    {
        if (_result is null || _polBody is null) return;
        var r = _result;
        var b = _polBody;
        b.Children.Clear();
        var q = _polBox?.Text.Trim() ?? "";
        var filtering = q.Length > 0;
        bool M(params string?[] xs) => !filtering || xs.Any(x => x != null && x.Contains(q, StringComparison.OrdinalIgnoreCase));
        bool RuleM(NpaRule x) => M(x.Policy, x.App, x.Destination, x.Kind, x.PortsText, x.Action, x.ActionText);
        string Of(int shown, int total) => filtering && shown != total ? $"{shown:N0} de {total:N0}" : total.ToString("N0", Br);

        // ------------------------------------------------------------- Private Access
        var np = r.NpaPolicy;
        b.Children.Add(H2("Private Access — regras recebidas"));
        b.Children.Add(Sub("Política do Private Access (SRP) como o cliente montou: cada política do tenant, a aplicação, os destinos (hosts, sub-redes e domínios), protocolos/portas, ação e publishers. " +
                           "O cliente remonta a política periodicamente; abaixo vale a montagem mais recente do log."));
        if (np.IsEmpty)
            b.Children.Add(Notice("O npadebuglog do pacote não registrou nenhuma montagem da política do Private Access (o usuário pode não usar Private Access ou o log não cobre uma atualização da política).", Mute, Soft));
        else
        {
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

        // ------------------------------------------------------------- steering, exceções e bypass
        b.Children.Add(H2("Steering, exceções e bypass"));
        b.Children.Add(Sub("Listas que o tenant entregou ao cliente: o que fica fora do túnel (dentro e fora da empresa), categorias e apps em bypass, política de túnel e domínios sobrepostos."));
        if (r.PolicyLists.Count == 0) b.Children.Add(Notice("O pacote não traz nsexception.json, nsbypass.json, nssteering.json nem os demais arquivos de steering.", Mute, Soft));
        foreach (var l in r.PolicyLists)
        {
            var rows = l.Rows.Where(x => M(x)).ToList();
            if (filtering && rows.Count == 0 && !M(l.Title)) continue;
            b.Children.Add(Fold($"{l.Title} ({Of(rows.Count, l.Rows.Count)})", $"{l.Source} — {l.Description}", filtering || l.Rows.Count <= 30,
                () => Table(l.Headers, rows, null, max: 3000)));
        }

        // ------------------------------------------------------------- client config traduzida
        var cfg = r.Config.Where(c => M(c.Section, c.Item, c.Value, c.Meaning)).ToList();
        if (r.Config.Count > 0)
        {
            b.Children.Add(H2("Client config e steering (traduzidos)"));
            b.Children.Add(Sub("Os principais itens da configuração do cliente e do steering, com o que significam. Itens com ⚠ merecem atenção."));
            foreach (var g in cfg.GroupBy(c => c.Section))
                b.Children.Add(Fold($"{g.Key} ({g.Count()})", "", true,
                    () => Table(new[] { "Item", "Valor", "O que significa" }, g.Select(c => new[] { (c.Attention ? "⚠ " : "") + c.Item, c.Value, c.Meaning }), new double[] { 260, 280, 0 })));
        }

        // ------------------------------------------------------------- todos os arquivos
        b.Children.Add(H2("Todos os arquivos de configuração"));
        b.Children.Add(Sub("Cada chave de cada arquivo do pacote, exatamente como o cliente recebeu. Tokens, chaves e certificados aparecem mascarados."));
        if (r.ConfigFiles.Count == 0) { b.Children.Add(Notice("O pacote não traz arquivos de configuração.", Mute, Soft)); return; }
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
    }
}
