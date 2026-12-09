using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using NetskopeLogAnalyzer.Core;
using NetskopeLogAnalyzer.Services;

namespace NetskopeLogAnalyzer;

public partial class MainWindow
{
    private static Brush[] Palette => Theme.Palette;
    private static Brush BandCrit => Theme.BandCrit;
    private static Brush BandWarn => Theme.BandWarn;
    private static readonly CultureInfo Br = CultureInfo.GetCultureInfo("pt-BR");

    private AppSettings _settings = AppSettings.Load();
    private UpdateInfo? _update;

    // ================================================================= inicialização v3

    private void InitV3()
    {
        Loaded += async (_, _) =>
        {
            if (_settings.AutoCheckUpdates && !AppSettings.UpdatesDisabledByPolicy && (_settings.LastUpdateCheck is null || DateTime.Now - _settings.LastUpdateCheck > TimeSpan.FromHours(12)))
                await CheckUpdatesAsync(false);
        };
    }

    private static void Try(Action a) { try { a(); } catch (Exception) { } }

    // ================================================================= helpers de layout

    private static TextBlock H2(string text, Thickness? m = null) => T(text, 22, FontWeights.Bold, margin: m ?? new Thickness(0, 26, 0, 6));
    private static TextBlock Sub(string text) => T(text, 13.5, fg: Mute, margin: new Thickness(0, 0, 0, 10));

    private static Border Card(UIElement child, Thickness? margin = null) => new()
    {
        Background = White, BorderBrush = LineBrush, BorderThickness = new Thickness(1), CornerRadius = new CornerRadius(12),
        Padding = new Thickness(14, 12, 14, 12), Margin = margin ?? new Thickness(0, 0, 0, 12), Child = child,
    };

    private static Border Notice(string text, Brush fg, Brush bg) => new()
    {
        Background = bg, CornerRadius = new CornerRadius(12), Padding = new Thickness(14, 10, 14, 10), Margin = new Thickness(0, 4, 0, 10),
        Child = T(text, 14, FontWeights.SemiBold, fg),
    };

    private static string N(double v, string fmt = "0.#") => v.ToString(fmt, Br);
    private static string Tm(DateTime t) => t.ToString("dd/MM HH:mm:ss", CultureInfo.InvariantCulture);

    private IEnumerable<MetricSeries> SeriesStarting(params string[] prefixes) =>
        _result!.Series.Values.Where(s => s.Points.Count > 0 && prefixes.Any(p => s.Key.Equals(p, StringComparison.OrdinalIgnoreCase) || s.Key.StartsWith(p + ":", StringComparison.OrdinalIgnoreCase)))
            .OrderBy(s => s.Key, StringComparer.OrdinalIgnoreCase);

    private static string StatsText(MetricSeries s)
    {
        if (s.Stats is not BaselineStats st) return "";
        var u = s.Unit.Length > 0 ? " " + s.Unit : "";
        var worstLabel = s.HigherIsWorse ? "máx." : "mín.";
        var p = s.HigherIsWorse ? "p95" : "p5";
        var txt = $"mediana {N(st.P50)}{u} · {p} {N(st.P95)}{u} · {worstLabel} {N(st.PeakValue)}{u} às {Tm(st.PeakTime)} · média {N(st.Mean)}{u} · {st.Count:N0} amostras";
        if (s.Warn != null) txt += $" · {N(st.PctWarn, "0")}% do tempo em atenção";
        if (s.Crit != null && st.PctCrit > 0) txt += $" · {N(st.PctCrit, "0")}% crítico";
        return txt;
    }

    private UIElement ChartBlock(string title, IEnumerable<MetricSeries> seriesEnum, string? subtitle = null, double height = 170, double? yMin = null, double? yMax = null)
    {
        var series = seriesEnum.Take(8).ToList();
        var sp = new StackPanel();
        sp.Children.Add(T(title, 15, FontWeights.Bold));
        if (subtitle != null) sp.Children.Add(T(subtitle, 12, fg: Mute));
        var chart = new TimeChart { Height = height, From = _result!.Start, To = _result.End, YMin = yMin, YMax = yMax, Margin = new Thickness(0, 6, 0, 4) };
        for (var i = 0; i < series.Count; i++) chart.Lines.Add(new TimeChart.Line(series[i], Palette[i % Palette.Length]));
        if (series.Count > 0) { chart.Unit = series[0].Unit; if (series.Select(s => s.Unit).Distinct().Count() == 1) { chart.Warn = series[0].Warn; chart.Crit = series[0].Crit; } }
        foreach (var inc in _result.Incidents) chart.Bands.Add((inc.Start, inc.End > inc.Start ? inc.End : inc.Start.AddMinutes(1), inc.Severity == Severity.Critical ? BandCrit : BandWarn));
        sp.Children.Add(chart);
        foreach (var (s, i) in series.Select((s, i) => (s, i)))
        {
            var row = new DockPanel { Margin = new Thickness(0, 2, 0, 0) };
            var dot = new System.Windows.Shapes.Rectangle { Width = 10, Height = 10, Fill = Palette[i % Palette.Length], Margin = new Thickness(0, 4, 6, 0), VerticalAlignment = VerticalAlignment.Top };
            DockPanel.SetDock(dot, Dock.Left);
            row.Children.Add(dot);
            row.Children.Add(T(s.Label + (StatsText(s) is { Length: > 0 } t ? " — " + t : ""), 12, fg: Ink));
            sp.Children.Add(row);
        }
        return Card(sp);
    }

    private UIElement IncidentCard(Incident inc)
    {
        var (fg, bg) = SevColors(inc.Severity);
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.Children.Add(new Border { Background = SevBar(inc.Severity), CornerRadius = new CornerRadius(12, 0, 0, 12) });
        var sp = new StackPanel { Margin = new Thickness(16, 14, 16, 16) };
        Grid.SetColumn(sp, 1); grid.Children.Add(sp);

        var tags = new StackPanel { Orientation = Orientation.Horizontal };
        tags.Children.Add(Pill(Report.SeverityLabel(inc.Severity), fg, bg));
        tags.Children.Add(T($"{Tm(inc.Start)} → {inc.End:HH:mm:ss}  ·  {TelemetryParser.Fmt(inc.Duration)}  ·  {inc.Kind}", 12.5, fg: Mute, wrap: false));
        sp.Children.Add(tags);
        if (inc.Impact.Length > 0) sp.Children.Add(T(inc.Impact, 14, margin: new Thickness(0, 6, 0, 0)));

        if (inc.Causes.FirstOrDefault() is Cause top && top.Category != "Indeterminado")
        {
            var box = new StackPanel();
            box.Children.Add(T($"Causa provável · confiança {Confidence(top.Confidence)}", 12.5, FontWeights.SemiBold, Green));
            box.Children.Add(T(top.Title, 15.5, FontWeights.Bold, margin: new Thickness(0, 2, 0, 4)));
            box.Children.Add(T("Por quê: " + top.Evidence, 13.5));
            box.Children.Add(T("O que fazer: " + top.Recommendation, 13.5, margin: new Thickness(0, 4, 0, 0)));
            var fk = top.FindingKey ?? inc.FindingKey;
            if (fk != null && _result!.Findings.FirstOrDefault(x => x.Key == fk) is Finding fnd)
            {
                var b = new Button { Content = "Ver como resolver", Style = (Style)FindResource("Small"), HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 8, 0, 0) };
                b.Click += (_, _) => ShowFinding(fnd);
                box.Children.Add(b);
            }
            sp.Children.Add(new Border { BorderBrush = Green, BorderThickness = new Thickness(1.5), Background = GreenBg, CornerRadius = new CornerRadius(10), Padding = new Thickness(14, 10, 14, 12), Margin = new Thickness(0, 10, 0, 0), Child = box });
        }
        else sp.Children.Add(T("Os logs não mostram a causa: nada de anormal na rede, no DNS, na máquina ou no tenant nos 5 minutos anteriores.", 13.5, fg: Mute, margin: new Thickness(0, 8, 0, 0)));
        if (inc.Causes.Count > 1)
        {
            sp.Children.Add(H4("Outras hipóteses"));
            foreach (var c in inc.Causes.Skip(1).Where(c => c.Category != "Indeterminado"))
                sp.Children.Add(T($"•  {c.Title} (confiança {Confidence(c.Confidence)}). {c.Evidence}", 13));
        }
        if (inc.Evidence.Count > 0)
        {
            sp.Children.Add(H4("O que os logs registraram (5 min antes até o fim)"));
            sp.Children.Add(new TextBox
            {
                Text = string.Join(Environment.NewLine, inc.Evidence.Select(e => $"{Tm(e.Time)}  [{e.Source}]  {e.Text}")),
                IsReadOnly = true, FontFamily = Mono, FontSize = 12, Background = Soft, BorderBrush = LineBrush, Padding = new Thickness(8), MaxHeight = 220,
                TextWrapping = TextWrapping.NoWrap, HorizontalScrollBarVisibility = ScrollBarVisibility.Auto, VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            });
        }
        return new Border { BorderBrush = inc.InFocusWindow ? Theme.Accent : LineBrush, BorderThickness = new Thickness(inc.InFocusWindow ? 2 : 1), CornerRadius = new CornerRadius(12), Background = White, Margin = new Thickness(0, 0, 0, 6), ClipToBounds = true, Child = grid };
    }

    // ================================================================= Configurações

    private void Settings_Click(object sender, RoutedEventArgs e) => OpenSettings();

    // ================================================================= atualização automática

    private async Task<bool> CheckUpdatesAsync(bool manual)
    {
        try
        {
            var u = await UpdateService.CheckAsync(CancellationToken.None);
            _settings.LastUpdateCheck = DateTime.Now; _settings.Save();
            if (u is null) return false;
            _update = u;
            if (!manual && _settings.SkippedVersion == u.Version.ToString(3)) return true;
            UpdateText.Text = $"Nova versão {u.Version.ToString(3)} do Netskope Log Analyzer disponível (você está na {UpdateService.Current.ToString(3)}).";
            BtnUpdateNow.Content = UpdateService.IsInstalled ? "Atualizar agora" : "Baixar";
            UpdateBar.Visibility = Visibility.Visible;
            if (!manual && _settings.AutoInstallUpdates && UpdateService.IsInstalled) UpdateNow_Click(this, new RoutedEventArgs());
            return true;
        }
        catch (Exception ex)
        {
            if (manual) MessageBox.Show(this, "Não foi possível verificar atualizações:\n" + ex.Message, "Netskope Log Analyzer");
            return false;
        }
    }

    private async void UpdateNow_Click(object sender, RoutedEventArgs e)
    {
        if (_update is null) return;
        if (!UpdateService.IsInstalled) { OpenUrlSafe(_update.PageUrl); return; }
        BtnUpdateNow.IsEnabled = false;
        try
        {
            var path = await UpdateService.DownloadAndVerifyAsync(_update, new Progress<string>(s => UpdateText.Text = s), CancellationToken.None);
            UpdateText.Text = "Instalando… o aplicativo será reaberto ao final.";
            UpdateService.LaunchInstaller(path);
            Application.Current.Shutdown();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            UpdateText.Text = "A instalação foi cancelada (a confirmação do Windows não foi aceita).";
            BtnUpdateNow.IsEnabled = true;
        }
        catch (Exception ex)
        {
            UpdateText.Text = "Falha na atualização: " + ex.Message;
            BtnUpdateNow.IsEnabled = true;
        }
    }

    private void UpdateNotes_Click(object sender, RoutedEventArgs e) { if (_update != null) ShowNotes($"Novidades da versão {_update.Version.ToString(3)}", _update.Notes); }

    private void UpdateSkip_Click(object sender, RoutedEventArgs e)
    {
        if (_update != null) { _settings.SkippedVersion = _update.Version.ToString(3); _settings.Save(); }
        UpdateBar.Visibility = Visibility.Collapsed;
    }

    private static void OpenUrlSafe(string url)
    {
        if (!IsHttps(url)) return;
        try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); } catch (Exception) { }
    }
}
