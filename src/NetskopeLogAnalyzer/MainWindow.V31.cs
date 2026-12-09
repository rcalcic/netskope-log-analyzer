namespace NetskopeLogAnalyzer;

/// <summary>Cores de situação usadas nas tabelas e cartões de desempenho.</summary>
public partial class MainWindow
{
    private static (System.Windows.Media.Brush Fg, System.Windows.Media.Brush Bg) StatusColors(string s) => s switch
    {
        "crítico" => (Red, RedBg), "atenção" => (AmberText, AmberBg), "bom" => (Green, GreenBg), _ => (Mute, Soft),
    };
}
