using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetskopeLogAnalyzer.Core;

/// <summary>Um protocolo/faixa de portas de uma aplicação privada (ex.: TCP 8080-8090).</summary>
public sealed record NpaPort(string Proto, int Low, int High)
{
    public bool Covers(string proto, int port) =>
        (Proto == "ANY" || proto == "ANY" || string.Equals(Proto, proto, StringComparison.OrdinalIgnoreCase)) && port >= Low && port <= High;

    public string Range => Low == High ? Low.ToString(CultureInfo.InvariantCulture) : Low <= 1 && High >= 65535 ? "todas" : $"{Low}-{High}";

    public static string Format(IEnumerable<NpaPort> ports) =>
        string.Join(" · ", ports.GroupBy(p => p.Proto).OrderBy(g => g.Key == "TCP" ? 0 : g.Key == "UDP" ? 1 : 2)
            .Select(g => g.Key + " " + string.Join(", ", g.OrderBy(p => p.Low).Select(p => p.Range).Distinct())));
}

/// <summary>Aplicação privada (host/IP/rede + portas) que o cliente recebeu na política do Private Access (SRP).</summary>
public sealed class NpaApp
{
    public required string Host { get; init; }
    public List<NpaPort> Ports { get; } = new();
    /// <summary>De onde veio: npadebuglog ou um arquivo de configuração.</summary>
    public string Source { get; set; } = "npadebuglog";
    public string? Name { get; set; }
    public DateTime? First { get; set; }
    public DateTime? Last { get; set; }
    public int Seen { get; set; }
    /// <summary>Apareceu na última atualização de política registrada (false = só em atualizações anteriores).</summary>
    public bool Current { get; set; } = true;
    public string PortsText => Ports.Count == 0 ? "—" : NpaPort.Format(Ports);
}

/// <summary>Regra de política do Private Access aplicada a um host (nome da regra, destino, portas e ação).</summary>
public sealed class NpaRule
{
    public required string Name { get; init; }
    public required string Host { get; init; }
    public List<NpaPort> Ports { get; } = new();
    public string Action { get; set; } = "";
    public DateTime? First { get; set; }
    public DateTime? Last { get; set; }
    public int Seen { get; set; }
    public bool Current { get; set; } = true;
    public string PortsText => Ports.Count == 0 ? "—" : NpaPort.Format(Ports);
    public string ActionText => NpaPolicy.ActionLabel(Action);
}

/// <summary>Destino que o cliente consultou na política (tráfego interceptado para uma aplicação privada).</summary>
public sealed class NpaLookup
{
    public required string Host { get; init; }
    public required string Proto { get; init; }
    public int Port { get; init; }
    public int Count { get; set; }
    public DateTime First { get; set; }
    public DateTime Last { get; set; }
    /// <summary>Aplicação privada recebida que cobre este destino (null = nenhuma das definições conhecidas).</summary>
    public string? MatchedApp { get; set; }
}

/// <summary>Tudo o que o pacote mostra sobre a política do Private Access entregue ao usuário/dispositivo.</summary>
public sealed class NpaPolicyInfo
{
    public List<NpaApp> Apps { get; } = new();
    public List<NpaRule> Rules { get; } = new();
    public List<NpaLookup> Lookups { get; } = new();
    /// <summary>Nomes resolvidos pelo túnel (DNS das aplicações privadas) → quantidade.</summary>
    public Dictionary<string, int> TunnelDns { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Atualizações da política (SRP): horário e status informado pelo cliente (1 = baixada com sucesso).</summary>
    public List<(DateTime Time, int Status)> Pulls { get; } = new();
    /// <summary>Linhas de política que o app não soube interpretar (formato novo ou diferente), agrupadas.</summary>
    public List<(string Sample, int Count, DateTime Last)> Other { get; } = new();
    public DateTime? LastUpdate { get; set; }
    public bool IsEmpty => Apps.Count == 0 && Rules.Count == 0 && Pulls.Count == 0 && Lookups.Count == 0 && Other.Count == 0;
}

/// <summary>
/// Lê, do npadebuglog e dos arquivos de configuração, a política do Private Access que o cliente recebeu:
/// aplicações privadas (host + protocolos/portas), regras (nome, destino, ação), atualizações da política (SRP)
/// e os destinos que o cliente consultou. Linhas parecidas com política mas em formato desconhecido são guardadas
/// para o analista não perder nada.
/// </summary>
public sealed class NpaPolicyCollector
{
    private const RegexOptions Opt = RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;
    private static readonly Regex TimeRe = new(@"^\[?(?:[^\]\s]*?:)?(\d{4})[/-](\d\d)[/-](\d\d)[ T](\d\d):(\d\d):(\d\d)", Opt);
    private static readonly Regex AddedRe = new(@"Added protocols\s+(?<body>.+)$", Opt);
    private static readonly Regex HostRuleRe = new(@"Adding (?:Host )?Rule Name:\s*(?<name>.*?)\s+(?<host>[^\s;]+?):(?<body>(?:tcp|udp|icmp|any|\d{1,3}):.*?)\s*Action:\s*(?<act>[A-Za-z_-]+)", Opt);
    private static readonly Regex FirstPortRe = new(@"^(?<host>.+?):(?<p>tcp|udp|icmp|any|\d{1,3}):(?<r>\*|\d{1,5}(?:\s*-\s*\d{1,5})?)$", Opt);
    private static readonly Regex PortRe = new(@"^(?<p>tcp|udp|icmp|any|\d{1,3}):(?<r>\*|\d{1,5}(?:\s*-\s*\d{1,5})?)$", Opt);
    private static readonly Regex SrpRe = new(@"SRP live status is (-?\d+)", Opt);
    private static readonly Regex LookupRe = new(@"Getting policy rule for host (?<host>\S+?),? ip \S+?,? proto (?<p>\d+),? port (?<port>\d+)", Opt);
    private static readonly Regex TunnelDnsRe = new(@"Tunnel DNS request for (?<host>[^\s,]+)", Opt);
    private static readonly Regex PolicyLike = new(@"\bSRP\b|private ?app|app ?segment|Rule Name|policy rule|Added protocols|reachab|publisher", Opt);
    private static readonly Regex NoiseRe = new(@"Getting policy rule for host|Tunnel DNS request", Opt);

    private readonly Dictionary<string, NpaApp> _apps = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, NpaRule> _rules = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, NpaLookup> _lookups = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (string Sample, int Count, DateTime Last)> _other = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seenLines = new(StringComparer.Ordinal);
    private readonly NpaPolicyInfo _info = new();

    public static bool IsNpaLog(string baseName) => baseName.StartsWith("npadebuglog", StringComparison.OrdinalIgnoreCase);

    /// <summary>Lê o texto inteiro do npadebuglog (inclui linhas de continuação, que herdam o horário da anterior).</summary>
    public void OnFile(string text)
    {
        DateTime? cur = null;
        using var reader = new StringReader(text);
        string? line;
        var n = 0;
        while ((line = reader.ReadLine()) != null)
        {
            if (++n > InputLimits.MaxEntries) break;
            if (line.Length == 0) continue;
            if (line.Length > 16384) line = line[..16384];
            var tm = TimeRe.Match(line);
            if (tm.Success && TryTime(tm) is DateTime t) cur = t;
            if (cur is not DateTime time) continue;
            if (line.IndexOf("Added protocols", StringComparison.OrdinalIgnoreCase) < 0 && line.IndexOf("Rule", StringComparison.OrdinalIgnoreCase) < 0
                && line.IndexOf("SRP", StringComparison.Ordinal) < 0 && line.IndexOf("Tunnel DNS", StringComparison.OrdinalIgnoreCase) < 0
                && !PolicyLike.IsMatch(line)) continue;
            // o mesmo npadebuglog em dois pacotes conta uma vez
            if (_seenLines.Count < 1_000_000 ? !_seenLines.Add(line) : _seenLines.Contains(line)) continue;
            try { OnLine(time, line); }
            catch (RegexMatchTimeoutException) { }
        }
    }

    private static DateTime? TryTime(Match m)
    {
        try
        {
            int G(int i) => int.Parse(m.Groups[i].Value, CultureInfo.InvariantCulture);
            return new DateTime(G(1), G(2), G(3), G(4), G(5), G(6));
        }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private void OnLine(DateTime t, string line)
    {
        if (SrpRe.Match(line) is { Success: true } s)
        {
            if (int.TryParse(s.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var st) && _info.Pulls.Count < 20000) _info.Pulls.Add((t, st));
            return;
        }
        if (HostRuleRe.Match(line) is { Success: true } hr)
        {
            var name = Clean(hr.Groups["name"].Value);
            var host = Clean(hr.Groups["host"].Value);
            if (name.Length == 0 || host.Length == 0) return;
            var ports = ParsePorts(hr.Groups["body"].Value);
            var act = hr.Groups["act"].Value.Trim();
            var key = name + "|" + host + "|" + NpaPort.Format(ports) + "|" + act;
            if (!_rules.TryGetValue(key, out var r))
            {
                if (_rules.Count >= 20000) return;
                r = new NpaRule { Name = name, Host = host, Action = act };
                r.Ports.AddRange(ports);
                _rules[key] = r;
            }
            Touch(r, t);
            return;
        }
        if (AddedRe.Match(line) is { Success: true } ad)
        {
            var parts = ad.Groups["body"].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            string? host = null;
            var ports = new List<NpaPort>();
            foreach (var p in parts)
            {
                if (host is null && FirstPortRe.Match(p) is { Success: true } f)
                {
                    host = Clean(f.Groups["host"].Value);
                    if (Port(f.Groups["p"].Value, f.Groups["r"].Value) is NpaPort np) ports.Add(np);
                }
                else if (PortRe.Match(p) is { Success: true } pm && Port(pm.Groups["p"].Value, pm.Groups["r"].Value) is NpaPort np2) ports.Add(np2);
            }
            if (host is null || host.Length == 0) { Other(t, line); return; }
            AddApp(host, ports, t, "npadebuglog", null);
            return;
        }
        if (LookupRe.Match(line) is { Success: true } lk)
        {
            var host = Clean(lk.Groups["host"].Value);
            var proto = ProtoName(lk.Groups["p"].Value);
            if (!int.TryParse(lk.Groups["port"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var port)) return;
            var key = host + "|" + proto + "|" + port;
            if (!_lookups.TryGetValue(key, out var l))
            {
                if (_lookups.Count >= 20000) return;
                l = new NpaLookup { Host = host, Proto = proto, Port = port, First = t, Last = t };
                _lookups[key] = l;
            }
            l.Count++;
            if (t < l.First) l.First = t;
            if (t > l.Last) l.Last = t;
            return;
        }
        if (TunnelDnsRe.Match(line) is { Success: true } dn)
        {
            var h = Clean(dn.Groups["host"].Value).TrimEnd('.');
            if (h.Length > 0 && (_info.TunnelDns.Count < 5000 || _info.TunnelDns.ContainsKey(h))) _info.TunnelDns[h] = _info.TunnelDns.GetValueOrDefault(h) + 1;
            return;
        }
        if (!NoiseRe.IsMatch(line) && PolicyLike.IsMatch(line)) Other(t, line);
    }

    private void Other(DateTime t, string line)
    {
        var msg = MessageOf(line);
        var key = Analyzer.Normalize(msg);
        if (_other.TryGetValue(key, out var o)) { _other[key] = (o.Sample, o.Count + 1, t > o.Last ? t : o.Last); return; }
        if (_other.Count < 300) _other[key] = (msg.Length > 400 ? msg[..400] + "…" : msg, 1, t);
    }

    /// <summary>Tira o prefixo de horário/thread/arquivo para agrupar linhas iguais.</summary>
    private static string MessageOf(string line)
    {
        var m = Regex.Match(line, @"^\[[^\]]*\]\s+t\w+\s+\[\w+\]\s+\S+\s?(.*)$");
        if (m.Success) return m.Groups[1].Value;
        m = Regex.Match(line, @"^\S+ \S+\s+\S+\s+p\w+\s+t\w+\s+\w+\s+\S+\s?(.*)$");
        return m.Success ? m.Groups[1].Value : line.Trim();
    }

    private static void Touch(NpaRule r, DateTime t)
    {
        r.Seen++;
        if (r.First is null || t < r.First) r.First = t;
        if (r.Last is null || t > r.Last) r.Last = t;
    }

    private void AddApp(string host, List<NpaPort> ports, DateTime? t, string source, string? name)
    {
        if (!_apps.TryGetValue(host, out var a))
        {
            if (_apps.Count >= 20000) return;
            a = new NpaApp { Host = host, Source = source, Name = name };
            _apps[host] = a;
        }
        foreach (var p in ports) if (!a.Ports.Contains(p)) a.Ports.Add(p);
        if (name != null) a.Name ??= name;
        a.Seen++;
        if (t is DateTime tt)
        {
            if (a.First is null || tt < a.First) a.First = tt;
            if (a.Last is null || tt > a.Last) a.Last = tt;
        }
    }

    private static string Clean(string s) => SafeText.Printable(s).Trim().Trim(',', ';', '"', '\'');

    private static string ProtoName(string p) => p.ToLowerInvariant() switch
    {
        "6" or "tcp" => "TCP", "17" or "udp" => "UDP", "1" or "icmp" => "ICMP", "any" or "0" or "*" => "ANY", var x => x.ToUpperInvariant(),
    };

    private static NpaPort? Port(string proto, string range)
    {
        var r = range.Replace(" ", "", StringComparison.Ordinal);
        if (r == "*") return new NpaPort(ProtoName(proto), 1, 65535);
        var parts = r.Split('-');
        if (!int.TryParse(parts[0], NumberStyles.Integer, CultureInfo.InvariantCulture, out var lo)) return null;
        var hi = lo;
        if (parts.Length > 1 && !int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out hi)) return null;
        if (lo < 0 || hi > 65535 || hi < lo) return null;
        return new NpaPort(ProtoName(proto), lo, hi);
    }

    private static List<NpaPort> ParsePorts(string body)
    {
        var list = new List<NpaPort>();
        foreach (var p in body.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (PortRe.Match(p) is { Success: true } m && Port(m.Groups["p"].Value, m.Groups["r"].Value) is NpaPort np && !list.Contains(np)) list.Add(np);
        return list;
    }

    // ------------------------------------------------------------------ JSON

    private static readonly Regex AppContainerKey = new(@"private.?app|npa.?app|app.?segment|privateapps|segments", Opt);
    private static readonly string[] NameKeys = { "app_name", "appName", "name", "display_name", "displayName" };
    private static readonly string[] HostKeys = { "host", "hosts", "hostname", "domain", "domains", "fqdn", "address", "addresses", "ip", "ips", "destination", "destinations" };
    private static readonly string[] PortKeys = { "protocols", "protocol", "ports", "port", "port_ranges" };

    /// <summary>Procura, nos arquivos de configuração, listas de aplicações privadas (nome, hosts, portas).</summary>
    public void OnJson(string file, JsonElement root)
    {
        var budget = 20000;
        Walk(file, root, null, 0, ref budget);
    }

    private void Walk(string file, JsonElement e, string? parentKey, int depth, ref int budget)
    {
        if (depth > 12 || --budget <= 0) return;
        if (e.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in e.EnumerateObject())
            {
                if (p.Value.ValueKind == JsonValueKind.Array && AppContainerKey.IsMatch(p.Name))
                    foreach (var item in p.Value.EnumerateArray()) TryApp(file, item);
                else Walk(file, p.Value, p.Name, depth + 1, ref budget);
            }
        }
        else if (e.ValueKind == JsonValueKind.Array)
            foreach (var item in e.EnumerateArray()) Walk(file, item, parentKey, depth + 1, ref budget);
    }

    private void TryApp(string file, JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object) return;
        string? Prop(string[] keys) => keys.Select(k => item.TryGetProperty(k, out var v) ? v : default).Where(v => v.ValueKind != JsonValueKind.Undefined).Select(Text).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x));
        var name = Prop(NameKeys);
        var hostsText = Prop(HostKeys);
        if (hostsText is null) return;
        var ports = new List<NpaPort>();
        foreach (var k in PortKeys)
        {
            if (!item.TryGetProperty(k, out var pv)) continue;
            foreach (var spec in PortSpecs(pv))
            {
                var m = Regex.Match(spec, @"^(?:(?<p>tcp|udp|icmp|any)\s*[:/ ]\s*)?(?<r>\*|\d{1,5}(?:\s*-\s*\d{1,5})?)(?:\s*/\s*(?<p2>tcp|udp))?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
                if (!m.Success) continue;
                var proto = m.Groups["p"].Success ? m.Groups["p"].Value : m.Groups["p2"].Success ? m.Groups["p2"].Value : "tcp";
                if (Port(proto, m.Groups["r"].Value) is NpaPort np && !ports.Contains(np)) ports.Add(np);
            }
        }
        foreach (var h in hostsText.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            AddApp(Clean(h), ports, null, file, name is null ? null : Clean(name));
    }

    private static IEnumerable<string> PortSpecs(JsonElement v)
    {
        switch (v.ValueKind)
        {
            case JsonValueKind.Number: yield return v.GetRawText(); break;
            case JsonValueKind.String:
                foreach (var s in (v.GetString() ?? "").Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) yield return s;
                break;
            case JsonValueKind.Array:
                foreach (var x in v.EnumerateArray()) foreach (var s in PortSpecs(x)) yield return s;
                break;
            case JsonValueKind.Object:
                var proto = Field("type") ?? Field("protocol") ?? Field("proto") ?? "tcp";
                var port = Field("port") ?? Field("ports") ?? Field("range");
                if (port != null) foreach (var s in port.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)) yield return proto + ":" + s;
                break;
        }
        string? Field(string k) => v.TryGetProperty(k, out var p) ? Text(p) : null;
    }

    private static string? Text(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => v.GetString(),
        JsonValueKind.Number => v.GetRawText(),
        JsonValueKind.Array => string.Join(",", v.EnumerateArray().Select(Text).Where(s => !string.IsNullOrEmpty(s))),
        _ => null,
    };

    // ------------------------------------------------------------------ fechamento

    public NpaPolicyInfo Finish()
    {
        var info = _info;
        info.Pulls.Sort((a, b) => a.Time.CompareTo(b.Time));
        info.Apps.AddRange(_apps.Values.OrderBy(a => a.Name ?? "", StringComparer.OrdinalIgnoreCase).ThenBy(a => a.Host, StringComparer.OrdinalIgnoreCase));
        info.Rules.AddRange(_rules.Values.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Host, StringComparer.OrdinalIgnoreCase));
        // A política inteira é reenviada a cada atualização (a cada ~15 min e na conexão do túnel): o que não
        // apareceu na última leva foi removido ou trocado no tenant.
        var last = info.Apps.Where(a => a.Source == "npadebuglog").Select(a => a.Last).Concat(info.Rules.Select(r => r.Last)).Where(x => x != null).Select(x => x!.Value).DefaultIfEmpty().Max();
        if (last != default)
        {
            info.LastUpdate = last;
            var batches = info.Apps.Where(a => a.Last != null).Select(a => a.Last!.Value).Concat(info.Rules.Where(r => r.Last != null).Select(r => r.Last!.Value)).Distinct().Count();
            var cut = last.AddMinutes(-2);
            if (batches > 1)
            {
                foreach (var a in info.Apps.Where(a => a.Source == "npadebuglog")) a.Current = a.Last >= cut;
                foreach (var r in info.Rules) r.Current = r.Last >= cut;
            }
        }
        foreach (var l in _lookups.Values.OrderByDescending(l => l.Count))
        {
            l.MatchedApp = info.Apps.FirstOrDefault(a => HostMatches(a.Host, l.Host) && (a.Ports.Count == 0 || a.Ports.Any(p => p.Covers(l.Proto, l.Port)))) is NpaApp app
                ? (app.Name is { Length: > 0 } nm ? nm + " (" + app.Host + ")" : app.Host) : null;
            info.Lookups.Add(l);
        }
        info.Other.AddRange(_other.Values.OrderByDescending(o => o.Count));
        return info;
    }

    // ------------------------------------------------------------------ correspondência de destino

    /// <summary>O destino (nome ou IP) está coberto pela definição da aplicação (nome exato, curinga, IP, rede CIDR ou faixa)?</summary>
    public static bool HostMatches(string pattern, string host)
    {
        var p = pattern.Trim().TrimEnd('.').ToLowerInvariant();
        var h = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (p.Length == 0 || h.Length == 0) return false;
        if (p == h || p == "*") return true;
        if (p.StartsWith("*.", StringComparison.Ordinal)) { var b = p[2..]; return h == b || h.EndsWith("." + b, StringComparison.Ordinal); }
        if (p.Contains('*'))
        {
            try { return Regex.IsMatch(h, "^" + Regex.Escape(p).Replace(@"\*", ".*") + "$", RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200)); }
            catch (RegexMatchTimeoutException) { return false; }
        }
        if (!IPAddress.TryParse(h, out var ip) || ip.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
        var v = ToUInt(ip);
        var slash = p.IndexOf('/');
        if (slash > 0 && IPAddress.TryParse(p[..slash], out var net) && int.TryParse(p[(slash + 1)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out var bits) && bits is >= 0 and <= 32)
        {
            var mask = bits == 0 ? 0u : uint.MaxValue << (32 - bits);
            return (v & mask) == (ToUInt(net) & mask);
        }
        var dash = p.IndexOf('-');
        if (dash > 0 && IPAddress.TryParse(p[..dash], out var a) && IPAddress.TryParse(p[(dash + 1)..], out var b2))
            return v >= ToUInt(a) && v <= ToUInt(b2);
        return false;
    }

    private static uint ToUInt(IPAddress ip)
    {
        var b = ip.GetAddressBytes();
        return b.Length == 4 ? (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]) : 0;
    }
}

public static class NpaPolicy
{
    public static string ActionLabel(string action) => action.ToLowerInvariant() switch
    {
        "allow" or "permit" => "permitir",
        "block" or "deny" => "bloquear",
        "remediate" => "remediar (alerta ao usuário)",
        "" => "—",
        var x => x,
    };

    /// <summary>Aplicações privadas recebidas que cobrem o domínio informado pelo analista.</summary>
    public static List<NpaApp> AppsFor(NpaPolicyInfo p, string domain) =>
        p.Apps.Where(a => NpaPolicyCollector.HostMatches(a.Host, domain)).ToList();

    public static List<NpaRule> RulesFor(NpaPolicyInfo p, string domain) =>
        p.Rules.Where(r => NpaPolicyCollector.HostMatches(r.Host, domain)).ToList();
}
