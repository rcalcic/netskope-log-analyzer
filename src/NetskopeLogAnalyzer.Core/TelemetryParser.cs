using System.Globalization;
using System.Text.Json;

namespace NetskopeLogAnalyzer.Core;

/// <summary>Séries de métricas derivadas dos logs (latência até o POP, RTT do túnel, contagens por minuto) e formatação de duração.</summary>
public static class TelemetryParser
{
    public static string Fmt(TimeSpan t) => t.TotalDays >= 2 ? $"{(int)t.TotalDays}d{t.Hours:00}h" : t.TotalHours >= 1 ? $"{(int)t.TotalHours}h{t.Minutes:00}min" : t.TotalMinutes >= 1 ? $"{(int)t.TotalMinutes}min{t.Seconds:00}s" : $"{t.Seconds}s";

    internal static void Add(AnalysisResult r, string key, DateTime t, double? v, string source)
    {
        if (v is not double d || double.IsNaN(d) || double.IsInfinity(d)) return;
        r.GetOrAddSeries(key, () => MetricCatalog.Create(key, source)).Points.Add(new MetricPoint(t, d));
    }

    private static bool TryTime(JsonElement o, out DateTime t)
    {
        t = default;
        var s = S(o, "t");
        if (s is null) return false;
        // guarda o horário de parede registrado na máquina (os logs do Netskope também são horário local)
        if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var dto)) { t = dto.DateTime; return true; }
        return DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out t);
    }

    internal static string? S(JsonElement o, string name)
    {
        if (o.ValueKind != JsonValueKind.Object || !o.TryGetProperty(name, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString(),
            JsonValueKind.Number => v.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => null,
        };
    }

    internal static double? D(JsonElement o, string name)
    {
        if (o.ValueKind != JsonValueKind.Object || !o.TryGetProperty(name, out var v)) return null;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d)) return d;
        if (v.ValueKind == JsonValueKind.String && double.TryParse(v.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) return d;
        return null;
    }

    private static bool? B(JsonElement o, string name)
    {
        if (o.ValueKind != JsonValueKind.Object || !o.TryGetProperty(name, out var v)) return null;
        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String => v.GetString() is "true" or "1" or "yes" ? true : v.GetString() is "false" or "0" or "no" ? false : null,
            JsonValueKind.Number => v.GetDouble() != 0,
            _ => null,
        };
    }
}

/// <summary>Guarda, por instante, quais processos mais consumiam (para apontar o culpado num incidente).</summary>
public static class ProcessTimeline
{
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<AnalysisResult, List<(DateTime Time, double TopCpu, string Top)>> Table = new();

    internal static void Add(AnalysisResult r, DateTime t, JsonElement top)
    {
        var list = Table.GetOrCreateValue(r);
        var parts = new List<string>();
        double topCpu = 0;
        foreach (var p in top.EnumerateArray()) topCpu = Math.Max(topCpu, TelemetryParser.D(p, "cpu") ?? 0);
        foreach (var p in top.EnumerateArray().Take(3))
        {
            var n = TelemetryParser.S(p, "n") ?? "?";
            var c = TelemetryParser.D(p, "cpu");
            var m = TelemetryParser.D(p, "memMb");
            parts.Add(c is double cc ? $"{n} {cc:0}% CPU{(m is double mm ? $", {mm:0} MB" : "")}" : n);
        }
        list.Add((t, topCpu, string.Join("; ", parts)));
    }

    public static string? TopAt(AnalysisResult r, DateTime from, DateTime to)
    {
        if (!Table.TryGetValue(r, out var list)) return null;
        // o instante de maior consumo de CPU dentro da janela
        return list.Where(x => x.Time >= from && x.Time <= to).OrderByDescending(x => x.TopCpu).Select(x => x.Top).FirstOrDefault();
    }
}

/// <summary>Classifica saltos do traceroute em rede local, provedor/Internet ou Netskope.</summary>
public static class PathSegments
{
    public static string Classify(string? ip, int index)
    {
        if (string.IsNullOrEmpty(ip) || ip == "*") return "sem resposta";
        if (IsNetskope(ip)) return "Netskope";
        if (IsPrivate(ip)) return index <= 2 ? "Rede local" : "Rede privada/CGNAT";
        return "Provedor / Internet";
    }

    public static bool IsNetskope(string ip) => ip.StartsWith("163.116.", StringComparison.Ordinal) || ip.StartsWith("162.10.", StringComparison.Ordinal) || ip.StartsWith("8.36.116.", StringComparison.Ordinal) || ip.StartsWith("8.39.144.", StringComparison.Ordinal) || ip.StartsWith("31.186.239.", StringComparison.Ordinal);

    public static bool IsPrivate(string ip)
    {
        var p = ip.Split('.');
        if (p.Length != 4 || !int.TryParse(p[0], out var a) || !int.TryParse(p[1], out var b)) return false;
        return a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || (a == 100 && b >= 64 && b <= 127) || a == 127 || (a == 169 && b == 254);
    }
}
