using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using NetskopeLogAnalyzer.Core;

namespace NetskopeLogAnalyzer;

/// <summary>4.4 — aba Configuração: política do Private Access recebida (aplicações e regras) e todas as chaves de todos os arquivos de configuração, com filtro.</summary>
public partial class MainWindow
{
    private readonly DispatcherTimer _cfgTimer = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private bool _cfgTimerHooked;
    private TextBox? _cfgBox;
    private StackPanel? _cfgBody;

    private void ConfigExtras(StackPanel p)
    {
        if (!_cfgTimerHooked)
        {
            _cfgTimerHooked = true;
            _cfgTimer.Tick += (_, _) => { _cfgTimer.Stop(); RenderConfigBody(); };
        }
        p.Children.Add(H2("Buscar nas regras e configurações", new Thickness(0, 26, 0, 4)));
        p.Children.Add(Sub("Filtra regras e aplicações do Private Access, destinos consultados e todas as chaves dos arquivos (ex.: intranet, 3389, failClose, 10.20.)."));
        _cfgBox = new TextBox { Padding = new Thickness(8, 6, 8, 6), FontSize = 14, MaxLength = 200, Margin = new Thickness(0, 0, 0, 8), ToolTip = "Digite parte de um nome, host, IP, porta, chave ou valor" };
        _cfgBox.TextChanged += (_, _) => { _cfgTimer.Stop(); _cfgTimer.Start(); };
        _cfgBody = new StackPanel();
        p.Children.Add(_cfgBox);
        p.Children.Add(_cfgBody);
        RenderConfigBody();
    }

    private void RenderConfigBody()
    {
        if (_result is null || _cfgBody is null) return;
        var b = _cfgBody;
        b.Children.Clear();
        var q = _cfgBox?.Text.Trim() ?? "";
        bool M(params string?[] xs) => q.Length == 0 || xs.Any(x => x != null && x.Contains(q, StringComparison.OrdinalIgnoreCase));

        // ------------------------------------------------------------- Private Access
        var np = _result.NpaPolicy;
        b.Children.Add(H2("Private Access — política recebida"));
        b.Children.Add(Sub("Aplicações privadas (destinos e portas) e regras que o cliente recebeu do tenant na política do Private Access (SRP, renovada a cada ~15 min e a cada conexão do túnel), lidas do npadebuglog e dos arquivos de configuração. “Antiga” = veio numa atualização anterior, mas não na mais recente (foi removida ou alterada no tenant)."));
        if (np.IsEmpty)
            b.Children.Add(Notice("O pacote não mostra a política do Private Access: o npadebuglog não registrou aplicações nem regras (o nível de log pode não incluir a SRP) ou o usuário não usa Private Access.", Mute, Soft));
        else
        {
            var parts = new List<string> { $"{np.Apps.Count} aplicação(ões) privada(s)", $"{np.Rules.Count} regra(s)" };
            if (np.Pulls.Count > 0) parts.Add($"{np.Pulls.Count} atualização(ões) da política, {np.Pulls.Count(x => x.Status == 1)} com sucesso");
            if (np.LastUpdate is DateTime lu) parts.Add("última leva de definições " + Tm(lu));
            var stale = np.Apps.Count(a => !a.Current) + np.Rules.Count(r => !r.Current);
            if (stale > 0) parts.Add($"{stale} item(ns) que não vieram na última atualização");
            b.Children.Add(T(string.Join(" · ", parts) + ".", 14, FontWeights.SemiBold, margin: new Thickness(0, 0, 0, 8)));
            if (np.Pulls.Count > 0 && np.Pulls[^1].Status != 1)
                b.Children.Add(Notice($"A última busca da política ({Tm(np.Pulls[^1].Time)}) retornou status {np.Pulls[^1].Status} (1 = sucesso): o cliente pode estar usando uma política desatualizada.", AmberText, AmberBg));

            var rules = np.Rules.Where(r => M(r.Name, r.Host, r.PortsText, r.Action, r.ActionText)).ToList();
            b.Children.Add(H4($"Regras ({rules.Count}{(q.Length > 0 ? " de " + np.Rules.Count : "")})"));
            b.Children.Add(Table(new[] { "Regra", "Destino", "Protocolos/portas", "Ação", "Visto por último", "Situação" },
                rules.Select(r => new[] { r.Name, r.Host, r.PortsText, r.ActionText, r.Last is DateTime l ? Tm(l) : "—", r.Current ? "atual" : "antiga" }),
                new double[] { 0, 240, 200, 150, 130, 80 }, max: 2000));

            var apps = np.Apps.Where(a => M(a.Name, a.Host, a.PortsText, a.Source)).ToList();
            b.Children.Add(H4($"Aplicações privadas ({apps.Count}{(q.Length > 0 ? " de " + np.Apps.Count : "")})"));
            b.Children.Add(Table(new[] { "Aplicação", "Destino (host, IP ou rede)", "Protocolos/portas", "Origem", "Visto por último", "Situação" },
                apps.Select(a => new[] { a.Name ?? "—", a.Host, a.PortsText, a.Source, a.Last is DateTime l ? Tm(l) : "—", a.Current ? "atual" : "antiga" }),
                new double[] { 200, 0, 220, 150, 130, 80 }, max: 2000));

            var lookups = np.Lookups.Where(l => M(l.Host, l.Proto + " " + l.Port, l.MatchedApp)).OrderBy(l => l.MatchedApp is null ? 0 : 1).ThenByDescending(l => l.Count).ToList();
            if (np.Lookups.Count > 0)
            {
                var unmatched = np.Lookups.Count(l => l.MatchedApp is null);
                b.Children.Add(H4($"Destinos que o cliente consultou na política ({lookups.Count})"));
                if (unmatched > 0) b.Children.Add(Sub($"{unmatched} destino(s) não batem com nenhuma aplicação privada conhecida: o usuário tentou acessar algo que a política recebida não cobre (ou a definição da aplicação usa outro nome/IP)."));
                b.Children.Add(Table(new[] { "Destino", "Protocolo/porta", "Vezes", "Primeira", "Última", "Aplicação que cobre" },
                    lookups.Select(l => new[] { l.Host, $"{l.Proto} {l.Port}", l.Count.ToString("N0", Br), Tm(l.First), Tm(l.Last), l.MatchedApp ?? "⚠ nenhuma conhecida" }),
                    new double[] { 0, 120, 70, 130, 130, 260 }, max: 1000));
            }
            var dns = np.TunnelDns.Where(k => M(k.Key)).OrderByDescending(k => k.Value).ToList();
            if (dns.Count > 0)
            {
                b.Children.Add(H4($"Nomes resolvidos pelo túnel ({dns.Count})"));
                b.Children.Add(T(string.Join(", ", dns.Take(300).Select(k => $"{k.Key} ({k.Value:N0})")), 13, margin: new Thickness(0, 0, 0, 10)));
            }
            var other = np.Other.Where(o => M(o.Sample)).ToList();
            if (other.Count > 0)
            {
                b.Children.Add(H4($"Outras linhas de política ({other.Count}) — formato que o app ainda não interpreta"));
                b.Children.Add(new TextBox
                {
                    Text = string.Join(Environment.NewLine, other.Take(200).Select(o => $"{o.Count}x  último {Tm(o.Last)}  {o.Sample}")),
                    IsReadOnly = true, FontFamily = Mono, FontSize = 12, Background = Soft, BorderBrush = LineBrush, Padding = new Thickness(8), MaxHeight = 260,
                    TextWrapping = TextWrapping.NoWrap, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto, Margin = new Thickness(0, 0, 0, 12),
                });
            }
        }

        // ------------------------------------------------------------- todos os arquivos
        b.Children.Add(H2("Todos os arquivos de configuração"));
        b.Children.Add(Sub("Cada chave de cada arquivo de configuração do pacote, exatamente como o cliente recebeu. Tokens, chaves e certificados aparecem mascarados. Clique no arquivo para abrir."));
        if (_result.ConfigFiles.Count == 0) { b.Children.Add(Notice("O pacote não traz arquivos de configuração.", Mute, Soft)); return; }
        var shown = 0;
        foreach (var f in _result.ConfigFiles)
        {
            var entries = q.Length == 0 || M(f.Name) ? f.Entries : f.Entries.Where(e => M(e.Key, e.Value)).ToList();
            if (q.Length > 0 && entries.Count == 0 && !M(f.Name)) continue;
            shown++;
            var count = f.Error ?? (q.Length > 0 && entries.Count != f.Entries.Count ? $"{entries.Count} de {f.Entries.Count} chave(s)" : $"{f.Entries.Count} chave(s)") + (f.Truncated ? " (truncado)" : "");
            var head = new StackPanel();
            head.Children.Add(T($"{f.Name}  ·  {count}", 15, FontWeights.SemiBold));
            if (f.Purpose.Length > 0) head.Children.Add(T(f.Purpose, 12.5, fg: Mute));
            var exp = new Expander { Header = head, Margin = new Thickness(0, 0, 0, 8), Foreground = Ink };
            var list = entries;
            void Build()
            {
                if (exp.Content != null) return;
                exp.Content = f.Error != null
                    ? Notice("Arquivo " + f.Error + ".", AmberText, AmberBg)
                    : new Border { Margin = new Thickness(0, 6, 0, 0), Child = Table(new[] { "Chave", "Valor" }, list.Select(e => new[] { e.Key, e.Value }), new double[] { 420, 0 }, max: 3000) };
            }
            exp.Expanded += (_, _) => Build();
            if (q.Length > 0 && entries.Count <= 300) { exp.IsExpanded = true; Build(); }
            b.Children.Add(exp);
        }
        if (shown == 0) b.Children.Add(Notice($"Nenhuma chave ou arquivo contém “{q}”.", Mute, Soft));
    }
}
