using System.Data;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using NetskopeLogAnalyzer.Core;

namespace NetskopeLogAnalyzer;

/// <summary>
/// 5.0 — seções de resultado no menu lateral: Diagnóstico, Linha do tempo, Private Access, Rede e túnel,
/// Máquina e usuário, Configuração, Pacote e Explorador. Tabelas ordenáveis e copiáveis.
/// </summary>
public partial class MainWindow
{
    private Finding? _focusFinding;

    // ================================================================= tabela ordenável e copiável

    private static readonly Regex DurRe = new(@"^\s*(?:(\d+)d)?\s*(?:(\d+)h)?\s*(?:(\d+)min)?\s*(?:(\d+)s)?\s*$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly Regex NumRe = new(@"^\s*[-+]?\d[\d.,]*", RegexOptions.Compiled | RegexOptions.CultureInvariant);
    private static readonly string[] DateFormats = { "dd/MM HH:mm:ss", "dd/MM HH:mm", "dd/MM/yyyy HH:mm:ss", "dd/MM/yyyy HH:mm", "dd/MM/yyyy", "dd/MM" };

    private static double? DateKey(string s)
    {
        var t = s.Trim();
        if (t.Length < 5) return null;
        var head = t.Length > 19 ? t[..19] : t;
        foreach (var len in new[] { head.Length, 16, 14, 11, 10, 5 })
        {
            if (len > head.Length) continue;
            if (DateTime.TryParseExact(head[..len], DateFormats, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d)) return d.Ticks;
        }
        return null;
    }

    private static double? DurationKey(string s)
    {
        var t = s.Trim();
        if (t.Length == 0 || !Regex.IsMatch(t, @"\d(d|h|min|s)\b")) return null;
        var m = DurRe.Match(t);
        if (!m.Success) return null;
        double G(int i) => m.Groups[i].Success ? double.Parse(m.Groups[i].Value, CultureInfo.InvariantCulture) : 0;
        return G(1) * 86400 + G(2) * 3600 + G(3) * 60 + G(4);
    }

    private static double? NumberKey(string s)
    {
        var m = NumRe.Match(s);
        if (!m.Success) return null;
        var t = m.Value.Trim();
        int dot = t.LastIndexOf('.'), comma = t.LastIndexOf(',');
        if (dot >= 0 && comma >= 0) t = dot > comma ? t.Replace(",", "") : t.Replace(".", "").Replace(',', '.');
        else if (comma >= 0) t = t.Length - comma - 1 == 3 && Regex.IsMatch(t, @"^\d{1,3}(,\d{3})+$") ? t.Replace(",", "") : t.Replace(',', '.');
        else if (dot >= 0 && Regex.IsMatch(t, @"^\d{1,3}(\.\d{3})+$")) t = t.Replace(".", "");
        return double.TryParse(t.TrimEnd('.', ','), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) ? v : null;
    }

    /// <summary>
    /// Tabela com ordenação por coluna (datas, durações e números ordenam pelo valor), seleção e cópia (Ctrl+C ou
    /// botão direito › Copiar tabela). Até 15 linhas a tabela cresce com o conteúdo; acima disso rola por dentro.
    /// </summary>
    private static FrameworkElement Table(string[] headers, IEnumerable<string[]> rowsEnum, double[]? widths = null, int max = 2000)
    {
        var all = rowsEnum.ToList();
        if (all.Count == 0)
            return new Border { BorderBrush = LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), Padding = new Thickness(12, 8, 12, 8), Margin = new Thickness(0, 0, 0, 12), Child = T("— sem dados —", 13, fg: Mute) };
        var rows = all.Take(max).ToList();
        var dt = new DataTable();
        var keys = new string?[headers.Length];
        for (var c = 0; c < headers.Length; c++)
        {
            dt.Columns.Add("c" + c, typeof(string));
            var values = rows.Select(r => c < r.Length ? r[c] ?? "" : "").Where(v => v.Length > 0 && v != "—" && v != "-").ToList();
            if (values.Count == 0) continue;
            Func<string, double?>? kf = values.All(v => DateKey(v) != null) ? DateKey
                : values.Count(v => DurationKey(v) != null) >= values.Count * 0.8 ? DurationKey
                : values.Count(v => NumberKey(v) != null) >= values.Count * 0.8 ? NumberKey : null;
            if (kf is null) continue;
            keys[c] = "k" + c;
            dt.Columns.Add("k" + c, typeof(double));
        }
        foreach (var r in rows)
        {
            var row = dt.NewRow();
            for (var c = 0; c < headers.Length; c++)
            {
                var v = SafeText.Printable(c < r.Length ? r[c] ?? "" : "");
                row["c" + c] = v;
                if (keys[c] != null)
                {
                    var k = DateKey(v) ?? DurationKey(v) ?? NumberKey(v);
                    row[keys[c]!] = k is double d ? d : DBNull.Value;
                }
            }
            dt.Rows.Add(row);
        }
        var grid = new DataGrid { ItemsSource = dt.DefaultView, HorizontalAlignment = HorizontalAlignment.Stretch, BorderThickness = new Thickness(0) };
        var wrap = new Style(typeof(TextBlock));
        wrap.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
        for (var c = 0; c < headers.Length; c++)
        {
            var w = widths != null && c < widths.Length && widths[c] > 0 ? new DataGridLength(widths[c]) : new DataGridLength(1, DataGridLengthUnitType.Star);
            grid.Columns.Add(new DataGridTextColumn
            {
                Header = headers[c], Binding = new Binding("c" + c), SortMemberPath = keys[c] ?? "c" + c, Width = w, MinWidth = w.IsStar ? 150 : 60, ElementStyle = wrap,
            });
        }
        if (rows.Count > 15) { grid.MaxHeight = 540; VirtualizingPanel.SetIsVirtualizing(grid, true); }
        else grid.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
        // a rolagem do mouse passa para a página quando a tabela não tem mais o que rolar
        grid.PreviewMouseWheel += (s, e) =>
        {
            var sv = FindChild<ScrollViewer>(grid);
            if (sv != null && sv.ScrollableHeight > 0 && !(e.Delta > 0 && sv.VerticalOffset <= 0) && !(e.Delta < 0 && sv.VerticalOffset >= sv.ScrollableHeight)) return;
            e.Handled = true;
            if (VisualTreeHelper.GetParent(grid) is UIElement parent)
                parent.RaiseEvent(new MouseWheelEventArgs(e.MouseDevice, e.Timestamp, e.Delta) { RoutedEvent = UIElement.MouseWheelEvent, Source = grid });
        };
        var menu = new ContextMenu();
        var copySel = new MenuItem { Header = "Copiar linhas selecionadas" };
        copySel.Click += (_, _) => ApplicationCommands.Copy.Execute(null, grid);
        var copyAll = new MenuItem { Header = "Copiar tabela inteira" };
        copyAll.Click += (_, _) =>
        {
            var sb = new StringBuilder();
            sb.AppendLine(string.Join("\t", headers));
            foreach (DataRowView v in dt.DefaultView) sb.AppendLine(string.Join("\t", Enumerable.Range(0, headers.Length).Select(i => (v["c" + i] as string ?? "").Replace("\n", " ").Replace("\t", " "))));
            try { Clipboard.SetText(sb.ToString()); } catch (System.Runtime.InteropServices.COMException) { }
        };
        menu.Items.Add(copySel); menu.Items.Add(copyAll);
        grid.ContextMenu = menu;
        var box = new StackPanel { Margin = new Thickness(0, 0, 0, 12) };
        box.Children.Add(new Border { BorderBrush = LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), ClipToBounds = true, Child = grid });
        if (all.Count > rows.Count) box.Children.Add(T($"Mostrando {rows.Count:N0} de {all.Count:N0} linhas — use a busca para filtrar.", 12, fg: Mute, margin: new Thickness(0, 4, 0, 0)));
        return box;
    }

    private static TChild? FindChild<TChild>(DependencyObject root) where TChild : DependencyObject
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var c = VisualTreeHelper.GetChild(root, i);
            if (c is TChild t) return t;
            if (FindChild<TChild>(c) is TChild found) return found;
        }
        return null;
    }

    /// <summary>Tabela com campo de busca que filtra as linhas.</summary>
    private FrameworkElement SearchableTable(string[] headers, List<string[]> rows, double[]? widths, string placeholder, int max = 2000)
    {
        var sp = new StackPanel();
        if (rows.Count <= 12) { sp.Children.Add(Table(headers, rows, widths, max)); return sp; }
        var box = new TextBox { Padding = new Thickness(8, 5, 8, 5), MaxLength = 200, Margin = new Thickness(0, 0, 0, 6), ToolTip = placeholder, Width = 360, HorizontalAlignment = HorizontalAlignment.Left };
        var host = new ContentControl { Content = Table(headers, rows, widths, max) };
        var timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(250) };
        timer.Tick += (_, _) =>
        {
            timer.Stop();
            var q = box.Text.Trim();
            host.Content = Table(headers, q.Length == 0 ? rows : rows.Where(r => r.Any(c => c != null && c.Contains(q, StringComparison.OrdinalIgnoreCase))).ToList(), widths, max);
        };
        box.TextChanged += (_, _) => { timer.Stop(); timer.Start(); };
        var line = new StackPanel { Orientation = Orientation.Horizontal };
        line.Children.Add(box);
        line.Children.Add(T("  " + placeholder, 12, fg: Mute, wrap: false, margin: new Thickness(0, 6, 0, 0)));
        sp.Children.Add(line);
        sp.Children.Add(host);
        return sp;
    }

    /// <summary>Bloco recolhível; o conteúdo só é montado ao abrir.</summary>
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

    private static TextBlock PageTitle(string text) => T(text, 26, FontWeights.Bold, margin: new Thickness(0, 0, 0, 4));

    // ================================================================= menu lateral

    private static TextBlock NavText(string text) => new() { Text = text, TextTrimming = TextTrimming.CharacterEllipsis };

    private static UIElement NavLabel(string text, int count, Brush? color)
    {
        var d = new DockPanel { LastChildFill = true };
        if (count > 0)
        {
            var badge = new Border { Background = color ?? Theme.Line, CornerRadius = new CornerRadius(9), Padding = new Thickness(7, 0, 7, 1), Margin = new Thickness(6, 0, 0, 0), VerticalAlignment = VerticalAlignment.Center,
                Child = new TextBlock { Text = count.ToString(CultureInfo.InvariantCulture), FontSize = 11.5, FontWeight = FontWeights.Bold, Foreground = color is null ? Theme.Ink : Theme.Surface } };
            DockPanel.SetDock(badge, Dock.Right);
            d.Children.Add(badge);
        }
        d.Children.Add(NavText(text));
        return d;
    }

    private void RenderNav()
    {
        var r = _result!;
        int c = r.Count(Severity.Critical), w = r.Count(Severity.Warning);
        TabDiagnosis.Header = NavLabel("Diagnóstico", c + w, c > 0 ? Red : w > 0 ? Amber : null);
        TabTimeline.Header = NavLabel("Linha do tempo", r.Incidents.Count, r.Incidents.Any(i => i.Severity == Severity.Critical) ? Red : null);
        TabNpa.Header = NavLabel("Private Access", 0, null);
        TabNetwork.Header = NavLabel("Rede e túnel", 0, null);
        TabDevice.Header = NavLabel("Máquina e usuário", 0, null);
        TabConfig.Header = NavLabel("Configuração", 0, null);
        TabFiles.Header = NavLabel("Pacote", 0, null);
        TabExplorer.Header = NavLabel("Explorador de logs", 0, null);
        foreach (var (tab, name) in new[] { (TabDiagnosis, "Diagnóstico"), (TabTimeline, "Linha do tempo"), (TabNpa, "Private Access"), (TabNetwork, "Rede e túnel"),
                     (TabDevice, "Máquina e usuário"), (TabConfig, "Configuração"), (TabFiles, "Pacote"), (TabExplorer, "Explorador de logs") })
            System.Windows.Automation.AutomationProperties.SetName(tab, name);

        var head = new StackPanel();
        head.Children.Add(T("PACOTE", 11, FontWeights.Bold, Mute));
        head.Children.Add(new TextBlock { Text = TxtFileName.Text, FontSize = 13, FontWeight = FontWeights.SemiBold, Foreground = Ink, TextWrapping = TextWrapping.Wrap, Margin = new Thickness(0, 2, 0, 0), ToolTip = TxtFileName.Text });
        string? Id(string label) => r.Identity.FirstOrDefault(i => i.Label == label)?.Value;
        var who = string.Join("\n", new[] { Id("E-mail registrado no Netskope"), Id("Hostname") ?? r.Facts.Host }.Where(x => !string.IsNullOrEmpty(x)));
        if (who.Length > 0) head.Children.Add(T(who, 12.5, fg: Mute, margin: new Thickness(0, 6, 0, 0)));
        if (r.Start is DateTime a && r.End is DateTime b) head.Children.Add(T($"Logs de {a:dd/MM HH:mm} a {b:dd/MM HH:mm}", 12.5, fg: Mute, margin: new Thickness(0, 2, 0, 0)));
        var newPkg = new Button { Content = "Abrir outro pacote", Style = (Style)FindResource("Small"), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 10, 0, 0) };
        newPkg.Click += (_, _) => { Tabs.Visibility = Visibility.Collapsed; DropView.Visibility = Visibility.Visible; };
        head.Children.Add(newPkg);
        Tabs.Tag = head;
    }

    // ================================================================= Diagnóstico

    private void ShowFinding(Finding f)
    {
        _focusFinding = f;
        RenderDiagnosis();
        Tabs.SelectedItem = TabDiagnosis;
    }

    private static readonly string[] CategoryOrder = { "Túnel", "Private Access", "Conectividade", "DNS", "Certificados", "Rede", "Desempenho", "Dispositivo", "Configuração", "Sistema", "Estabilidade", "Provisionamento" };

    private static int CategoryRank(string c) { var i = Array.IndexOf(CategoryOrder, c); return i < 0 ? 99 : i; }

    private void RenderDiagnosis()
    {
        var r = _result!;
        var p = DiagnosisPanel;
        p.Children.Clear();
        int c = r.Count(Severity.Critical), w = r.Count(Severity.Warning);
        var accent = c > 0 ? Red : w > 0 ? AmberText : Green;

        p.Children.Add(T(Report.Verdict(r), 28, FontWeights.Bold, accent));
        p.Children.Add(T($"{r.Entries.Count:N0} linhas em {r.Files.Count(f => f.Lines > 0)} arquivos, de {Report.Time(r.Start)} a {Report.Time(r.End)}. " +
                         "Falhas logo depois de ligar, voltar da suspensão, trocar de rede ou reiniciar o serviço não contam como problema.", 13.5, fg: Mute, margin: new Thickness(0, 6, 0, 0)));
        p.Children.Add(ContextChips());

        var grid = new Grid { Margin = new Thickness(0, 16, 0, 0) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(ActualWidth > 1250 ? 24 : 0) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = ActualWidth > 1250 ? new GridLength(360) : new GridLength(0) });
        var left = new StackPanel();
        var right = new StackPanel();
        Grid.SetColumn(right, 2);
        grid.Children.Add(left);
        grid.Children.Add(right);
        p.Children.Add(grid);
        var side = ActualWidth > 1250 ? right : left; // tela estreita: tudo numa coluna

        // relato do usuário (sintomas, site, horário)
        left.Children.Add(FocusBlock());

        // problemas atuais, agrupados por tema
        var problems = r.Findings.Where(f => f.Severity <= Severity.Warning && !f.Historical).ToList();
        left.Children.Add(T(problems.Count == 0 ? "Nenhum problema atual" : $"Problemas ({problems.Count})", 20, FontWeights.Bold, margin: new Thickness(0, 14, 0, 2)));
        if (problems.Count == 0)
            left.Children.Add(Notice("Nada crítico nem de atenção no período recente dos logs. Veja os informativos abaixo e a linha do tempo.", Green, GreenBg));
        else
            left.Children.Add(T("Clique em um item para ver o que significa, como resolver e exemplos do log.", 13, fg: Mute, margin: new Thickness(0, 0, 0, 6)));
        foreach (var g in problems.GroupBy(f => f.Category).OrderBy(g => g.Min(f => f.Severity)).ThenBy(g => CategoryRank(g.Key)))
        {
            left.Children.Add(T(g.Key.ToUpperInvariant(), 11.5, FontWeights.Bold, Mute, new Thickness(2, 10, 0, 6)));
            foreach (var f in g.OrderBy(f => f.Severity).ThenByDescending(f => f.Count))
                left.Children.Add(BuildCard(f, ReferenceEquals(f, _focusFinding)));
        }

        void Group(string title, string hint, List<Finding> items)
        {
            if (items.Count == 0) return;
            var open = _focusFinding != null && items.Contains(_focusFinding);
            left.Children.Add(Fold($"{title} ({items.Count})", hint, open, () =>
            {
                var sp = new StackPanel();
                foreach (var f in items) sp.Children.Add(BuildCard(f, ReferenceEquals(f, _focusFinding)));
                return sp;
            }));
        }
        left.Children.Add(new Border { Height = 10 });
        Group("Informativos", "Comportamentos esperados ou de baixo impacto, como falhas só durante trocas de rede.", r.Findings.Where(f => f.Severity == Severity.Info && !f.Historical).OrderByDescending(f => f.Count).ToList());
        Group("Histórico", $"Só aconteceram mais de {Report.RecencyText(r.RecencyHours)} antes da coleta (ou do horário informado).", r.Findings.Where(f => f.Historical && f.Severity <= Severity.Info).OrderBy(f => f.Severity).ToList());
        Group("Ruído conhecido", "Mensagens do cliente que aparecem em toda máquina e não indicam problema.", r.Findings.Where(f => f.Severity == Severity.Noise).OrderByDescending(f => f.Count).ToList());

        // lado: estado, fatos, resumo do caso, comparação com o pacote anterior
        side.Children.Add(StatusCard());
        if (HistoryBlock() is { } hb) side.Children.Add(hb);
        side.Children.Add(CaseCard());

        if (_focusFinding != null)
        {
            var target = _focusFinding;
            Dispatcher.BeginInvoke(DispatcherPriority.Loaded, () =>
            {
                foreach (var el in FindCards(p)) if (ReferenceEquals(el.Tag, target)) { el.BringIntoView(); break; }
            });
            _focusFinding = null;
        }
        else DiagnosisScroll.ScrollToTop();
    }

    private static IEnumerable<FrameworkElement> FindCards(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var c = VisualTreeHelper.GetChild(root, i);
            if (c is FrameworkElement fe && fe.Tag is Finding) yield return fe;
            foreach (var x in FindCards(c)) yield return x;
        }
    }

    private UIElement ContextChips()
    {
        var r = _result!;
        var F = r.Facts;
        string? Id(string label) => r.Identity.FirstOrDefault(i => i.Label == label)?.Value;
        var wp = new WrapPanel { Margin = new Thickness(0, 12, 0, 0) };
        void Chip(string label, string? value, string? tip = null)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var sp = new StackPanel();
            sp.Children.Add(T(label, 11, FontWeights.SemiBold, Mute, wrap: false));
            sp.Children.Add(new TextBlock { Text = value.Split('\n')[0], FontSize = 13.5, FontWeight = FontWeights.SemiBold, Foreground = Ink, TextTrimming = TextTrimming.CharacterEllipsis, MaxWidth = 300 });
            wp.Children.Add(new Border { Background = Soft, CornerRadius = new CornerRadius(10), Padding = new Thickness(12, 6, 12, 7), Margin = new Thickness(0, 0, 8, 8), Child = sp, ToolTip = tip ?? value });
        }
        Chip("Usuário", Id("E-mail registrado no Netskope"));
        Chip("Máquina", Id("Hostname") ?? F.Host);
        Chip("Sistema", F.OsName ?? F.Os);
        Chip("Netskope Client", F.Version);
        Chip("Tenant", F.TenantHost != null ? F.TenantHost + ".goskope.com" : F.TenantId);
        Chip("Perfil de configuração", F.ClientConfig);
        Chip("Localização", F.OnPrem);
        return wp;
    }

    private UIElement StatusCard()
    {
        var r = _result!;
        var F = r.Facts;
        var sp = new StackPanel();
        sp.Children.Add(T("Estado no fim dos logs", 16, FontWeights.Bold, margin: new Thickness(0, 0, 0, 8)));
        var g = new Grid();
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        g.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        var rows = new List<(string, UIElement)> { ("Internet (SWG)", ServiceElement(1, null)), ("Private Access", ServiceElement(2, F.NpaLast)) };
        void Add(string label, string? value) { if (!string.IsNullOrWhiteSpace(value)) rows.Add((label, T(value, 13, FontWeights.SemiBold))); }
        Add("Steering", F.Steering);
        Add("IP de saída", F.Egress);
        Add("POP Private Access", F.PopNpa);
        Add("POP Internet", F.PopSwg);
        Add("DNS do sistema", F.Dns);
        Add("Fail-close", F.FailClose == "true" ? "Ativo" : F.FailClose == "false" ? "Inativo" : null);
        Add("Usuário pode desabilitar", F.AllowDisable == "true" ? "Sim" : F.AllowDisable == "false" ? "Não" : null);
        Add("Outras VPNs", F.InstalledVpnApps);
        for (var i = 0; i < rows.Count; i++)
        {
            g.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            var l = T(rows[i].Item1, 13, fg: Mute, margin: new Thickness(0, 4, 14, 4), wrap: false);
            Grid.SetRow(l, i);
            g.Children.Add(l);
            var v = rows[i].Item2;
            if (v is FrameworkElement fe) fe.Margin = new Thickness(0, 4, 0, 4);
            Grid.SetRow(v, i); Grid.SetColumn(v, 1);
            g.Children.Add(v);
        }
        sp.Children.Add(g);
        return Card(sp, new Thickness(0, 0, 0, 12));
    }

    private UIElement CaseCard()
    {
        var r = _result!;
        var sp = new StackPanel();
        sp.Children.Add(T("Resumo do caso", 16, FontWeights.Bold, margin: new Thickness(0, 0, 0, 6)));
        if (r.CaseSummary.Count == 0) sp.Children.Add(T("Sem dados suficientes para o resumo.", 13, fg: Mute));
        foreach (var (q, a) in r.CaseSummary)
        {
            sp.Children.Add(T(q, 12.5, FontWeights.SemiBold, Mute, new Thickness(0, 8, 0, 1)));
            sp.Children.Add(T(a, 13.5));
        }
        return Card(sp, new Thickness(0, 0, 0, 12));
    }

    // ================================================================= Linha do tempo

    private static string Confidence(double c) => c >= 75 ? "alta" : c >= 50 ? "média" : "baixa";

    private void RenderTimelineSection()
    {
        var r = _result!;
        var p = TimelinePanel;
        p.Children.Clear();
        p.Children.Add(PageTitle("Linha do tempo"));
        p.Children.Add(Sub("Incidentes (quedas e falhas que duraram) com a causa mais provável, e todos os eventos do cliente em ordem."));

        p.Children.Add(H2($"Incidentes ({r.Incidents.Count})", new Thickness(0, 10, 0, 4)));
        p.Children.Add(Sub("Quedas curtas ao ligar, voltar da suspensão, trocar de rede ou reiniciar o serviço não entram. Clique para ver as evidências."));
        if (r.Incidents.Count == 0) p.Children.Add(Notice("Nenhum incidente no período analisado.", Green, GreenBg));
        foreach (var inc in r.Incidents.OrderByDescending(i => i.Start))
        {
            var top = inc.Causes.FirstOrDefault();
            var head = $"{Tm(inc.Start)} · {TelemetryParser.Fmt(inc.Duration)} · {inc.Title}";
            var detail = (top is null ? "" : top.Category == "Indeterminado" ? "Causa não identificada nos logs" : $"Causa provável: {top.Title} (confiança {Confidence(top.Confidence)})")
                         + (inc.InFocusWindow ? " · perto do horário informado" : "");
            var exp = Fold(head, detail, inc.InFocusWindow, () => IncidentCard(inc));
            if (exp.Header is StackPanel hs && hs.Children.Count > 0 && hs.Children[0] is TextBlock tb)
                tb.Foreground = inc.Severity == Severity.Critical ? Red : Ink;
            p.Children.Add(exp);
        }

        var ev = r.Events.OrderByDescending(e => e.Time).ToList();
        p.Children.Add(H2($"Eventos do cliente ({ev.Count:N0})"));
        p.Children.Add(Sub("Início e parada do serviço, túnel conectado e derrubado, (des)habilitar, troca de rede e de localização, suspensões."));
        p.Children.Add(SearchableTable(new[] { "Quando", "Evento", "Detalhe", "Arquivo" },
            ev.Select(e => new[] { Tm(e.Time), e.Label, e.Detail, e.File }).ToList(), new double[] { 130, 230, 0, 170 }, "filtra por evento, detalhe ou arquivo"));
    }

    // ================================================================= Private Access

    private void RenderNpaSection()
    {
        var r = _result!;
        var p = NpaPanel;
        p.Children.Clear();
        p.Children.Add(PageTitle("Private Access"));
        var sessions = r.NpaSessions.OrderBy(s => s.Start).ToList();
        var drops = sessions.Where(s => s.End != null && !s.Expected && !s.Stopped).ToList();
        p.Children.Add(Sub(sessions.Count == 0 ? "O npadebuglog não registrou sessões do Private Access no período."
            : $"{sessions.Count} sessão(ões) · {drops.Count} queda(s) não programada(s) · {sessions.Count(s => s.Expected)} reautenticação(ões) · {sessions.Count(s => s.Stopped)} parada(s) pelo próprio cliente (rede da empresa, desativação ou reinício)."));
        if (sessions.Count > 0)
        {
            p.Children.Add(H2("Sessões e quedas", new Thickness(0, 10, 0, 6)));
            p.Children.Add(Table(new[] { "Conectou", "POP", "Gateway", "RTT na escolha", "Terminou", "Motivo", "Voltou em" },
                sessions.AsEnumerable().Reverse().Select(s => new[]
                {
                    Tm(s.Start), s.Pop ?? "—", s.GatewayIp ?? "—", s.SelectRttMs is double rt ? $"{rt:0} ms" : "—",
                    s.End is DateTime e ? Tm(e) : "(ativa)", s.EndReason ?? "—", s.Downtime is TimeSpan d ? TelemetryParser.Fmt(d) : "—",
                }), new double[] { 130, 85, 120, 105, 130, 0, 90 }, 500));
            p.Children.Add(Sub("“Voltou em” desconta os períodos em que a máquina estava suspensa ou desligada."));
        }
        void Chart(string title, string? sub, params string[] keys) { var s = SeriesStarting(keys).ToList(); if (s.Count > 0) p.Children.Add(ChartBlock(title, s, sub)); }
        Chart("RTT até o gateway do Private Access", "Medido pelo túnel a cada 5 min.", "npa.gw.rtt");
        Chart("Retransmissões TCP no túnel", "Por 5 min. Picos antes de uma queda indicam perda no caminho (Wi-Fi/provedor).", "npa.gw.retrans");
        Chart("DNS pelo Private Access: respostas NXDOMAIN", "Proporção de nomes inexistentes nas consultas que passam pelo túnel.", "npa.dns.nxdomain");
        RenderNpaPolicy(p);
    }

    // ================================================================= Rede e túnel

    private void RenderNetworkSection()
    {
        var r = _result!;
        var p = NetworkPanel;
        p.Children.Clear();
        p.Children.Add(PageTitle("Rede e túnel"));
        p.Children.Add(Sub("Estado do túnel, POPs e latência medidos pelo próprio cliente, IP de saída, interfaces e DNS, capturas, tráfego e o que fica fora do túnel."));

        var states = r.States.Where(s => !s.State.StartsWith("Sem atividade", StringComparison.Ordinal)).OrderByDescending(s => s.Start).ToList();
        if (states.Count > 0)
        {
            p.Children.Add(H2("Estado do túnel", new Thickness(0, 10, 0, 6)));
            p.Children.Add(Sub("Cada mudança de estado registrada. Os períodos com a máquina suspensa ou desligada ficam de fora."));
            p.Children.Add(SearchableTable(new[] { "Serviço", "Estado", "Início", "Fim", "Duração" },
                states.Select(s => new[] { s.Service, s.State, Tm(s.Start), Tm(s.End), TelemetryParser.Fmt(s.Duration) }).ToList(), new double[] { 140, 0, 140, 140, 110 }, "filtra por serviço ou estado"));
        }
        if (r.Pops.Count > 0)
        {
            p.Children.Add(H2("POPs Netskope"));
            var bestPop = r.Pops.GroupBy(x => x.Service).Select(g => $"{g.Key}: {g.OrderBy(x => x.Avg).First().Pop} ({g.OrderBy(x => x.Avg).First().Avg:0} ms)");
            p.Children.Add(Sub("Latência medida pelo cliente na seleção de gateway (GSLB). POP mais rápido — " + string.Join(" · ", bestPop) + (r.Facts.PopNpa != null ? $" · POP do Private Access em uso: {r.Facts.PopNpa}" : "")));
            p.Children.Add(Table(new[] { "Serviço", "POP", "IP", "Medições", "Mín. (ms)", "Média (ms)", "Máx. (ms)", "Última", "Em" },
                r.Pops.Select(x => new[] { x.Service, x.Pop, x.Ip ?? "—", x.Samples.ToString(CultureInfo.InvariantCulture), N(x.Min, "0"), N(x.Avg, "0"), N(x.Max, "0"), N(x.Last, "0"), Tm(x.LastTime) }),
                new double[] { 120, 100, 130, 90, 90, 95, 90, 80, 130 }));
        }
        void Chart(string title, string? sub, params string[] keys) { var s = SeriesStarting(keys).ToList(); if (s.Count > 0) p.Children.Add(ChartBlock(title, s, sub)); }
        Chart("Latência até o melhor POP", "Menor latência em cada rodada de medição do GSLB.", "pop.best");
        Chart("Mudanças de rede detectadas pelo cliente", "Por 10 min. Sem troca real de rede, o normal é zero.", "net.changes");

        if (r.EgressHistory.Count > 0)
        {
            p.Children.Add(H2("IP de saída"));
            p.Children.Add(Table(new[] { "Desde", "IP de saída" }, r.EgressHistory.AsEnumerable().Reverse().Select(e => new[] { Tm(e.Key), e.Value }), new double[] { 160, 0 }));
        }
        foreach (var snap in r.Snapshots.Where(s => s.Interfaces.Count > 0 || s.ConnectionStates.Count > 0).Take(2))
        {
            p.Children.Add(H2("Interfaces — " + snap.Source));
            if (snap.Interfaces.Count > 0)
                p.Children.Add(Table(new[] { "Interface", "Estado", "Detalhe" }, snap.Interfaces.Select(i => new[] { i.Name, i.State, i.Detail }), new double[] { 200, 200, 0 }));
            if (snap.DefaultGateway != null || r.Facts.Dns != null) p.Children.Add(Sub($"Gateway padrão: {snap.DefaultGateway ?? "—"} · DNS: {r.Facts.Dns ?? "—"}"));
            if (snap.ConnectionStates.Count > 0) p.Children.Add(Sub("Conexões TCP: " + string.Join(" · ", snap.ConnectionStates.OrderByDescending(kv => kv.Value).Select(kv => $"{kv.Key} {kv.Value}"))));
        }
        if (r.DnsInterfaces.Count > 0)
        {
            p.Children.Add(H2("DNS por interface"));
            p.Children.Add(Sub("Interfaces de VPN antigas que continuam com DNS e domínio de pesquisa mandam consultas para servidores errados."));
            p.Children.Add(Table(new[] { "Interface", "Estado", "Servidores DNS", "Domínio de pesquisa", "Observação" },
                r.DnsInterfaces.Select(d => new[] { d.Interface, d.State, string.Join(", ", d.Servers), string.Join(", ", d.Search), d.Note }), new double[] { 150, 120, 200, 180, 0 }));
        }
        if (r.Captures.Count > 0)
        {
            p.Children.Add(H2("Capturas de pacotes"));
            p.Children.Add(Sub("nsouterpktdump = placa de rede (fora do túnel); nspktdump/npatunnel = dentro do túnel."));
            p.Children.Add(Table(new[] { "Arquivo", "Tipo", "Período", "Pacotes", "Fluxos TCP", "Retransmissões", "RST", "SYN sem resposta", "DNS", "Alertas TLS" },
                r.Captures.Select(c => new[]
                {
                    c.File + (c.Error != null ? $" ({c.Error})" : ""), c.LinkType,
                    c.First is DateTime a && c.Last is DateTime b ? $"{a:dd/MM HH:mm:ss}–{b:HH:mm:ss}" : "—",
                    c.Packets.ToString("N0", Br), c.TcpFlows.ToString("N0", Br), $"{c.Retransmissions:N0} ({c.RetransPct.ToString("0.#", Br)}%)",
                    c.Resets.ToString("N0", Br), c.HandshakeFailures.ToString(CultureInfo.InvariantCulture),
                    string.Join(" ", c.DnsRcodes.OrderByDescending(k => k.Value).Select(k => $"{k.Key} {k.Value}")), c.TlsAlerts.ToString(CultureInfo.InvariantCulture),
                }), new double[] { 0, 100, 150, 80, 80, 120, 60, 100, 140, 80 }));
        }
        if (r.Apps.Count > 0)
        {
            p.Children.Add(H2("Tráfego registrado pelo cliente"));
            p.Children.Add(Sub("Por processo e destino: tunelado para inspeção, em bypass (exceção) e UDP/QUIC bloqueado. Bloquear UDP/QUIC é o padrão do Netskope para forçar TCP/TLS."));
            p.Children.Add(Table(new[] { "Processo", "Destinos", "Tunelados", "Bypass", "UDP/QUIC bloqueado" },
                r.Apps.GroupBy(a => a.Process).Select(g => (g.Key, Hosts: g.Count(), Tun: g.Sum(a => a.Tunneled), Byp: g.Sum(a => a.Bypassed), Udp: g.Sum(a => a.BlockedUdp)))
                    .OrderByDescending(x => x.Tun + x.Byp + x.Udp).Take(50)
                    .Select(x => new[] { x.Key, x.Hosts.ToString(CultureInfo.InvariantCulture), x.Tun.ToString("N0", Br), x.Byp.ToString("N0", Br), x.Udp.ToString("N0", Br) }),
                new double[] { 0, 90, 110, 90, 150 }));
            p.Children.Add(Fold($"Por destino ({r.Apps.Count:N0})", "Cada processo × destino com as contagens e o primeiro e o último registro", false,
                () => SearchableTable(new[] { "Processo", "Destino", "Tunelados", "Bypass", "UDP bloq.", "Primeiro", "Último" },
                    r.Apps.Select(a => new[] { a.Process, a.Host, a.Tunneled.ToString("N0", Br), a.Bypassed.ToString("N0", Br), a.BlockedUdp.ToString("N0", Br), Tm(a.First), Tm(a.Last) }).ToList(),
                    new double[] { 130, 0, 90, 70, 80, 130, 130 }, "filtra por processo ou destino")));
        }
        if (r.PolicyLists.Count > 0)
        {
            p.Children.Add(H2("O que fica fora do túnel (steering)"));
            p.Children.Add(Sub("Listas que o tenant entregou ao cliente: exceções dentro e fora da empresa, fail-close, categorias e apps em bypass, política de túnel e domínios sobrepostos."));
            foreach (var l in r.PolicyLists)
                p.Children.Add(Fold($"{l.Title} ({l.Rows.Count:N0})", $"{l.Source} — {l.Description}", l.Rows.Count <= 12,
                    () => SearchableTable(l.Headers, l.Rows, null, "filtra a lista")));
        }
    }

    // ================================================================= Máquina e usuário

    private void RenderMachineSection()
    {
        var r = _result!;
        var p = DevicePanel;
        p.Children.Clear();
        p.Children.Add(PageTitle("Máquina e usuário"));
        p.Children.Add(Sub("Quem é o usuário, qual é a máquina, o que estava rodando na hora da coleta e o que pode interferir no Netskope. O pacote não mede CPU, memória nem Wi-Fi continuamente — os números são a foto do momento da coleta."));
        p.Children.Add(IdentityBlock());
        RenderDeviceV5(p);

        var perf = r.Performance.Where(m => m.Group != TacInsights.ResourceGroup).ToList();
        if (perf.Count > 0)
        {
            p.Children.Add(H2("Indicadores tirados dos logs"));
            p.Children.Add(Sub("Responsividade da máquina, estabilidade da rede, latência e reconexão do túnel, calculados a partir do que o próprio cliente registra."));
            p.Children.Add(Table(new[] { "Grupo", "Métrica", "Valor", "Referência", "Situação", "O que indica" },
                perf.Select(m => new[] { m.Group, m.Name, m.Value, m.Reference, m.Status, m.Meaning }), new double[] { 130, 220, 220, 110, 85, 0 }));
        }
        void Chart(string title, string? sub, params string[] keys) { var s = SeriesStarting(keys).ToList(); if (s.Count > 0) p.Children.Add(ChartBlock(title, s, sub)); }
        Chart("Atraso das tarefas periódicas do cliente", "Quanto as estatísticas de 5 em 5 min do túnel atrasaram. Picos = máquina sobrecarregada ou suspensão curta.", "perf.sched");
        Chart("Operações internas que estouraram o tempo", null, "perf.stall");

        var suspend = r.Events.Where(e => e.Label == "Suspensão").OrderByDescending(e => e.Time).ToList();
        if (suspend.Count > 0)
        {
            p.Children.Add(H2($"Períodos sem atividade ({suspend.Count})"));
            p.Children.Add(Sub("Intervalos de 15 min ou mais sem nenhuma linha em nenhum log: máquina suspensa, desligada ou com o serviço parado. Não contam como queda."));
            p.Children.Add(Table(new[] { "Início", "Detalhe" }, suspend.Select(e => new[] { Tm(e.Time), e.Detail }), new double[] { 140, 0 }));
        }
    }

    // ================================================================= Configuração

    private void RenderConfigSection()
    {
        var r = _result!;
        var p = ConfigPanel;
        p.Children.Clear();
        p.Children.Add(PageTitle("Configuração"));
        p.Children.Add(Sub("O que o tenant entregou a este dispositivo, traduzido, e todas as chaves de todos os arquivos de configuração. As políticas de Real-time Protection (web/SaaS) ficam no tenant e não vêm no pacote."));
        if (r.Config.Count > 0)
        {
            var attention = r.Config.Where(c => c.Attention).ToList();
            if (attention.Count > 0) p.Children.Add(Notice("Atenção: " + string.Join(" · ", attention.Select(c => $"{c.Item}: {c.Value}")), AmberText, AmberBg));
            foreach (var g in r.Config.GroupBy(c => c.Section))
            {
                p.Children.Add(H2(g.Key, new Thickness(0, 14, 0, 6)));
                p.Children.Add(Table(new[] { "Item", "Valor", "O que significa" }, g.Select(c => new[] { (c.Attention ? "⚠ " : "") + c.Item, c.Value, c.Meaning }), new double[] { 260, 260, 0 }));
            }
        }
        else p.Children.Add(Notice("O pacote não traz os arquivos de configuração (nsconfig.json, nssteering.json…).", AmberText, AmberBg));
        RenderConfigFiles(p);
    }

    // ================================================================= Pacote

    private void RenderFilesSection()
    {
        var r = _result!;
        var p = FilesPanel;
        p.Children.Clear();
        p.Children.Add(PageTitle("Pacote"));
        p.Children.Add(Sub($"{r.Files.Count} arquivo(s), {r.Entries.Count:N0} linhas de log" + (r.Captures.Count > 0 ? $", {r.Captures.Count} captura(s) de pacotes" : "") + "."));
        foreach (var gap in r.DataGaps) p.Children.Add(Notice(gap, AmberText, AmberBg));

        if (r.Coverage.Count > 0)
        {
            p.Children.Add(H2("Período coberto por cada log", new Thickness(0, 10, 0, 6)));
            p.Children.Add(Sub("Os logs giram por tamanho: um serviço pode cobrir semanas e outro só horas. Conclusões valem para o período de cada um."));
            p.Children.Add(Table(new[] { "Fonte", "De", "Até", "Duração", "Linhas" },
                r.Coverage.Select(c => new[] { c.Source, Tm(c.First), Tm(c.Last), TelemetryParser.Fmt(c.Span), c.Lines.ToString("N0", Br) }), new double[] { 0, 130, 130, 110, 100 }));
        }
        static string Size(long b) => b > 1048576 ? (b / 1048576.0).ToString("0.0", Br) + " MB" : Math.Ceiling(b / 1024.0) + " KB";
        p.Children.Add(H2("Arquivos"));
        p.Children.Add(Table(new[] { "Arquivo", "Tamanho", "Linhas", "Erros", "Alertas", "Período" },
            r.Files.OrderByDescending(f => f.Lines).Select(f => new[]
            {
                f.Name, Size(f.Size), f.Lines.ToString("N0", Br), f.Errors.ToString("N0", Br), f.Warnings.ToString("N0", Br),
                f.Lines > 0 ? Report.Time(f.First) + " → " + Report.Time(f.Last) : "configuração / texto",
            }), new double[] { 0, 90, 90, 80, 80, 250 }));
        if (r.Skipped.Count > 0) p.Children.Add(Sub("Não analisados (binários ou sensíveis): " + string.Join(", ", r.Skipped)));

        p.Children.Add(H2($"Mensagens não classificadas ({r.Unclassified.Count})"));
        p.Children.Add(Sub("Erros e alertas que não batem com nenhum padrão conhecido, agrupados (números, IPs e IDs normalizados). Selecione uma linha e use “Pesquisar” para procurar a mensagem na documentação e na comunidade Netskope."));
        if (r.Unclassified.Count == 0) { p.Children.Add(Notice("Nenhuma — todos os erros e alertas foram reconhecidos.", Green, GreenBg)); return; }
        var rows = r.Unclassified.Take(300).Select(u => new UnclassifiedRow
        {
            Message = u.Key, LevelText = u.Level == LogLevel.Warn ? "alerta" : "erro", Count = u.Count, Files = string.Join(", ", u.Files), Last = Report.Time(u.Last),
        }).ToList();
        var grid = new DataGrid { ItemsSource = rows, MaxHeight = 560, SelectionMode = DataGridSelectionMode.Single };
        var wrap = new Style(typeof(TextBlock));
        wrap.Setters.Add(new Setter(TextBlock.TextWrappingProperty, TextWrapping.Wrap));
        var mono = new Style(typeof(TextBlock), wrap);
        mono.Setters.Add(new Setter(TextBlock.FontFamilyProperty, Mono));
        mono.Setters.Add(new Setter(TextBlock.FontSizeProperty, 12.0));
        grid.Columns.Add(new DataGridTextColumn { Header = "Mensagem", Binding = new Binding(nameof(UnclassifiedRow.Message)), Width = new DataGridLength(1, DataGridLengthUnitType.Star), ElementStyle = mono });
        grid.Columns.Add(new DataGridTextColumn { Header = "Nível", Binding = new Binding(nameof(UnclassifiedRow.LevelText)), Width = new DataGridLength(70) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Qtde", Binding = new Binding(nameof(UnclassifiedRow.Count)), Width = new DataGridLength(70) });
        grid.Columns.Add(new DataGridTextColumn { Header = "Arquivos", Binding = new Binding(nameof(UnclassifiedRow.Files)), Width = new DataGridLength(200), ElementStyle = wrap });
        grid.Columns.Add(new DataGridTextColumn { Header = "Última", Binding = new Binding(nameof(UnclassifiedRow.Last)), Width = new DataGridLength(120) });
        var search = new Button { Content = "Pesquisar a mensagem selecionada", Style = (Style)FindResource("Small"), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 0, 0, 6), IsEnabled = false };
        grid.SelectionChanged += (_, _) => search.IsEnabled = grid.SelectedItem is UnclassifiedRow;
        search.Click += (s, e) => { if (grid.SelectedItem is UnclassifiedRow row) { search.DataContext = row; SearchUnclassified_Click(search, e); } };
        p.Children.Add(search);
        p.Children.Add(new Border { BorderBrush = LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(8), ClipToBounds = true, Child = grid });
    }
}
