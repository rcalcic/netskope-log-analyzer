using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetskopeLogAnalyzer.Core;

/// <summary>Um protocolo/faixa de portas de uma regra do Private Access (ex.: TCP 8080-8090).</summary>
public sealed record NpaPort(string Proto, int Low, int High)
{
    public bool Covers(string proto, int port) =>
        (Proto == "ANY" || proto == "ANY" || string.Equals(Proto, proto, StringComparison.OrdinalIgnoreCase)) && port >= Low && port <= High;

    public string Range => Low == High ? Low.ToString(CultureInfo.InvariantCulture) : Low <= 1 && High >= 65535 ? "todas" : $"{Low}-{High}";

    public static string Format(IEnumerable<NpaPort> ports) =>
        string.Join(" · ", ports.GroupBy(p => p.Proto).OrderBy(g => g.Key == "TCP" ? 0 : g.Key == "UDP" ? 1 : 2)
            .Select(g => g.Key + " " + string.Join(", ", g.OrderBy(p => p.Low).Select(p => p.Range).Distinct())));
}

/// <summary>
/// Uma regra da política do Private Access (SRP) como o cliente registrou: política, aplicação, tipo
/// (host, sub-rede ou domínio), destino, protocolos/portas, ação e publishers.
/// </summary>
public sealed class NpaRule
{
    public string Policy { get; set; } = "";
    public string App { get; set; } = "";
    /// <summary>Host, Sub-rede, Domínio (ou o tipo que o log informar).</summary>
    public string Kind { get; set; } = "Host";
    public string Destination { get; set; } = "";
    public List<NpaPort> Ports { get; } = new();
    /// <summary>Quantidade de protocolos/portas declarada pelo cliente (#proto); o log lista no máximo 20.</summary>
    public int DeclaredPorts { get; set; }
    public string Action { get; set; } = "";
    public List<string> Publishers { get; } = new();
    public bool? PrivateDns { get; set; }
    public bool? TrustSelfSigned { get; set; }
    /// <summary>De onde veio: npadebuglog ou um arquivo de configuração.</summary>
    public string Source { get; set; } = "npadebuglog";
    public DateTime? Time { get; set; }
    /// <summary>Está na política mais recente (false = só em políticas anteriores: foi removida ou alterada).</summary>
    public bool Current { get; set; } = true;

    public string PortsText => Ports.Count == 0 ? "—" : NpaPort.Format(Ports) + (PortsTruncated ? $" (+{DeclaredPorts - Ports.Count} não listadas no log)" : "");
    public bool PortsTruncated => DeclaredPorts > Ports.Count;
    public string ActionText => NpaPolicy.ActionLabel(Action);
    public string Key => string.Join("|", Policy, App, Kind, Destination, NpaPort.Format(Ports), DeclaredPorts, Action);
    public string Summary => $"{(Policy.Length > 0 ? Policy : "—")} › {(App.Length > 0 ? App : "—")} › {Destination} ({PortsText}) → {ActionText}";
    /// <summary>Regra genérica que pega tudo (ex.: default-service com destino “*”).</summary>
    public bool IsCatchAll => Destination is "*" or "0.0.0.0/0";
}

/// <summary>Uma aplicação privada (agrupamento das regras por política + aplicação).</summary>
public sealed class NpaApp
{
    public required string Policy { get; init; }
    public required string Name { get; init; }
    public List<string> Destinations { get; } = new();
    public List<NpaPort> Ports { get; } = new();
    public SortedSet<string> Actions { get; } = new(StringComparer.OrdinalIgnoreCase);
    public SortedSet<string> Kinds { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Publishers { get; } = new(StringComparer.OrdinalIgnoreCase);
    public bool? PrivateDns { get; set; }
    public bool Truncated { get; set; }
    public bool Current { get; set; } = true;
    public string PortsText => Ports.Count == 0 ? "—" : NpaPort.Format(Ports) + (Truncated ? " (lista parcial no log)" : "");
    public string ActionText => string.Join(", ", Actions.Select(NpaPolicy.ActionLabel));
}

/// <summary>Uma montagem da política do Private Access pelo cliente (“SRP version N built … #HostRules …”).</summary>
public sealed class NpaBuild
{
    public DateTime Time { get; init; }
    public int Version { get; init; }
    public long Bytes { get; init; }
    public string User { get; init; } = "";
    public int HostRules { get; init; }
    public int DomainRules { get; init; }
    public int SubnetRules { get; init; }
    public int Total => HostRules + DomainRules + SubnetRules;
    /// <summary>Regras lidas do log para esta montagem.</summary>
    public List<NpaRule> Rules { get; } = new();
    /// <summary>Sem a linha de fechamento (log cortado no meio da montagem).</summary>
    public bool Incomplete { get; init; }
    public int Added { get; set; }
    public int Removed { get; set; }
}

/// <summary>Destino que o cliente consultou na política (tráfego para uma aplicação privada).</summary>
public sealed class NpaLookup
{
    public required string Host { get; init; }
    public required string Proto { get; init; }
    public int Port { get; init; }
    public int Count { get; set; }
    public DateTime First { get; set; }
    public DateTime Last { get; set; }
    /// <summary>Regra que cobre o destino (null = nenhuma das regras recebidas).</summary>
    public string? MatchedApp { get; set; }
    /// <summary>Só a regra genérica de bloqueio (default) cobre o destino.</summary>
    public bool DefaultDrop { get; set; }
}

/// <summary>Rede/portas que o serviço do cliente passou a interceptar para o Private Access (nsdebuglog, npaConfigHandler).</summary>
public sealed class NpaIntercept
{
    public required string Proto { get; init; }
    public required string Network { get; init; }
    public required string Ports { get; set; }
    public DateTime Last { get; set; }
    public int Count { get; set; }
}

/// <summary>Tudo o que o pacote mostra sobre a política do Private Access entregue ao usuário/dispositivo.</summary>
public sealed class NpaPolicyInfo
{
    /// <summary>Regras da política mais recente, seguidas das que só aparecem em políticas anteriores (Current = false).</summary>
    public List<NpaRule> Rules { get; } = new();
    /// <summary>Regras agrupadas por política + aplicação.</summary>
    public List<NpaApp> Apps { get; } = new();
    public List<NpaBuild> Builds { get; } = new();
    /// <summary>Diferença entre as duas últimas montagens da política.</summary>
    public List<NpaRule> Added { get; } = new();
    public List<NpaRule> Removed { get; } = new();
    public List<NpaLookup> Lookups { get; } = new();
    public List<NpaIntercept> Intercepts { get; } = new();
    public Dictionary<string, int> TunnelDns { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Buscas da política (“SRP live status”): horário e status (1 = sucesso).</summary>
    public List<(DateTime Time, int Status)> Pulls { get; } = new();
    /// <summary>Linhas de política que o app não soube interpretar, agrupadas.</summary>
    public List<(string Sample, int Count, DateTime Last)> Other { get; } = new();
    public DateTime? LastUpdate { get; set; }
    /// <summary>Montagem em que a política mudou pela última vez (Added/Removed comparam com a anterior, ChangeBefore).</summary>
    public DateTime? LastChange { get; set; }
    public DateTime? ChangeBefore { get; set; }
    public NpaBuild? Latest => Builds.Count > 0 ? Builds[^1] : null;
    public IEnumerable<NpaRule> CurrentRules => Rules.Where(r => r.Current);
    public IEnumerable<string> Policies => CurrentRules.Select(r => r.Policy).Where(p => p.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase);
    public bool IsEmpty => Rules.Count == 0 && Builds.Count == 0 && Pulls.Count == 0 && Lookups.Count == 0 && Intercepts.Count == 0 && Other.Count == 0;
}

/// <summary>
/// Lê a política do Private Access que o cliente recebeu. Formato real do npadebuglog (cliente 120+):
/// <code>
/// [PC:2026-10-22 10:01:03.623 -03:00] t1 [info] policy.cpp:1199:buildFromParsedImpl():0x… Adding Host Rule
/// Policy Name: [ZTNA] - 300 - ACCESS_APP
/// App Name: [300 - ACCESS_APP]
/// 10.11.1.196:tcp:53; tcp:443; udp:53; (#proto:3)
/// Action:forward
/// Publishers:201c… 217c…
/// Use Private DNS: true
/// … policy.cpp:807:buildTimed(): SRP version 3 built in 25 ms, 62605 bytes, tenant [], user [x@y], #HostRules 1109 #DomainRules 17 #SubnetRules 179.
/// </code>
/// Também aceita o formato antigo de uma linha (“Added protocols …”, “Adding Host Rule Name: … Action:…”) e listas de
/// aplicações em JSON. Linhas parecidas com política mas em formato desconhecido são guardadas para o analista.
/// </summary>
public sealed class NpaPolicyCollector
{
    private const RegexOptions Opt = RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;
    private static readonly Regex TimeRe = new(@"^\[?(?:[^\]\s]*?:)?(\d{4})[/-](\d\d)[/-](\d\d)[ T](\d\d):(\d\d):(\d\d)", Opt);
    private static readonly Regex BlockStartRe = new(@"Adding (?<kind>\w+) Rule\s*$", Opt);
    private static readonly Regex BuildRe = new(@"SRP version (?<v>\d+) built in \d+ ms, (?<b>\d+) bytes(?:, tenant \[(?<t>[^\]]*)\])?(?:, user \[(?<u>[^\]]*)\])?.*?#HostRules (?<h>\d+)\s*#DomainRules (?<d>\d+)\s*#SubnetRules (?<s>\d+)", Opt);
    private static readonly Regex DestRe = new(@"^(?<dest>\S+?):(?<body>(?:tcp|udp|icmp|any):[^()]*?)\s*(?:\(#proto:(?<n>\d+)\))?\s*$", Opt);
    private static readonly Regex AddedRe = new(@"Added protocols\s+(?<body>.+)$", Opt);
    private static readonly Regex LegacyRuleRe = new(@"Adding (?:Host )?Rule Name:\s*(?<name>.*?)\s+(?<host>[^\s;]+?):(?<body>(?:tcp|udp|icmp|any|\d{1,3}):.*?)\s*Action:\s*(?<act>[A-Za-z_-]+)", Opt);
    private static readonly Regex FirstPortRe = new(@"^(?<host>.+?):(?<p>tcp|udp|icmp|any|\d{1,3}):(?<r>\*|\d{1,5}(?:\s*-\s*\d{1,5})?)$", Opt);
    private static readonly Regex PortRe = new(@"^(?<p>tcp|udp|icmp|any|\d{1,3}):(?<r>\*|\d{1,5}(?:\s*-\s*\d{1,5})?)$", Opt);
    private static readonly Regex SrpLiveRe = new(@"SRP live status is (-?\d+)", Opt);
    private static readonly Regex LookupRe = new(@"Getting policy rule for host (?<host>\S+?),? ip \S+?,? proto (?<p>\d+),? port (?<port>\d+)", Opt);
    private static readonly Regex TunnelDnsRe = new(@"Tunnel DNS request for (?<host>[^\s,]+)", Opt);
    private static readonly Regex InterceptRe = new(@"npaConfigHandler Adding (?<p>TCP|UDP) rule (?<net>[0-9a-fA-F.:]+(?:/\d+)?)_(?<ports>[\d:,]+)", Opt);
    private static readonly Regex PolicyLike = new(@"\bSRP\b|private ?app|app ?segment|Rule Name|Added protocols|Adding \w+ Rule", Opt);

    private readonly Dictionary<string, NpaBuild> _builds = new(StringComparer.Ordinal);
    private readonly List<NpaRule> _jsonRules = new();
    private readonly List<List<NpaRule>> _tails = new();
    private readonly Dictionary<string, NpaLookup> _lookups = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, NpaIntercept> _intercepts = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (string Sample, int Count, DateTime Last)> _other = new(StringComparer.Ordinal);
    private readonly HashSet<string> _seenLines = new(StringComparer.Ordinal);
    private readonly NpaPolicyInfo _info = new();
    private int _totalRules;

    public static bool IsNpaLog(string baseName) => baseName.StartsWith("npadebuglog", StringComparison.OrdinalIgnoreCase);
    public static bool IsServiceLog(string baseName) => baseName.StartsWith("nsdebuglog", StringComparison.OrdinalIgnoreCase);

    /// <summary>Lê o npadebuglog inteiro: blocos de regra (multilinha), montagens da política, consultas e DNS.</summary>
    public void OnFile(string text)
    {
        DateTime? cur = null;
        NpaRule? pending = null;
        var batch = new List<NpaRule>();
        using var reader = new StringReader(text);
        string? line;
        var n = 0;
        while ((line = reader.ReadLine()) != null)
        {
            if (++n > InputLimits.MaxEntries) break;
            if (line.Length == 0) continue;
            if (line.Length > 16384) line = line[..16384];
            var tm = TimeRe.Match(line);
            if (!tm.Success)
            {
                // linha de continuação: pertence ao bloco de regra em andamento
                if (pending != null) Continuation(pending, line.Trim());
                continue;
            }
            if (TryTime(tm) is DateTime t) cur = t;
            if (pending != null) { Commit(pending, batch); pending = null; }
            if (cur is not DateTime time) continue;
            try
            {
                if (BlockStartRe.Match(line) is { Success: true } bs)
                {
                    pending = new NpaRule { Kind = KindLabel(bs.Groups["kind"].Value), Time = time };
                    continue;
                }
                if (line.Contains("SRP version", StringComparison.Ordinal) && BuildRe.Match(line) is { Success: true } bm)
                {
                    AddBuild(bm, time, batch);
                    batch = new List<NpaRule>();
                    continue;
                }
                OnLine(time, line, batch);
            }
            catch (RegexMatchTimeoutException) { }
        }
        if (pending != null) Commit(pending, batch);
        // regras sem a linha de fechamento: o arquivo girou no meio da montagem (o resto está no arquivo seguinte)
        // ou o log foi cortado; é costurado na montagem seguinte em Finish
        if (batch.Count > 0 && _tails.Count < 1000) _tails.Add(batch);
    }

    /// <summary>Lê, no nsdebuglog, as redes/portas que o serviço intercepta para o Private Access.</summary>
    public void OnServiceLog(string text)
    {
        DateTime? cur = null;
        using var reader = new StringReader(text);
        string? line;
        var n = 0;
        while ((line = reader.ReadLine()) != null)
        {
            if (++n > InputLimits.MaxEntries) break;
            if (line.IndexOf("npaConfigHandler Adding", StringComparison.Ordinal) < 0) continue;
            if (TimeRe.Match(line) is { Success: true } tm && TryTime(tm) is DateTime t) cur = t;
            var m = InterceptRe.Match(line);
            if (!m.Success) continue;
            var proto = m.Groups["p"].Value.ToUpperInvariant();
            var net = m.Groups["net"].Value;
            var ports = m.Groups["ports"].Value.Replace(':', '-');
            if (ports == "0-65535") ports = "todas";
            var key = proto + "|" + net;
            if (!_intercepts.TryGetValue(key, out var ic))
            {
                if (_intercepts.Count >= 20000) continue;
                ic = new NpaIntercept { Proto = proto, Network = net, Ports = ports };
                _intercepts[key] = ic;
            }
            ic.Count++;
            // vale o que foi configurado por último
            if (cur is DateTime c && c >= ic.Last) { ic.Last = c; ic.Ports = ports; }
        }
    }

    private static string KindLabel(string k) => k.ToLowerInvariant() switch
    {
        "host" => "Host",
        "subnet" => "Sub-rede",
        "domain" => "Domínio",
        _ => k,
    };

    private static void Continuation(NpaRule r, string s)
    {
        if (s.Length == 0) return;
        string After(string prefix) => s[prefix.Length..].Trim();
        if (s.StartsWith("Policy Name:", StringComparison.OrdinalIgnoreCase)) r.Policy = Clean(After("Policy Name:"));
        else if (s.StartsWith("App Name:", StringComparison.OrdinalIgnoreCase)) r.App = Clean(Unbracket(After("App Name:")));
        else if (s.StartsWith("Action:", StringComparison.OrdinalIgnoreCase)) r.Action = Clean(After("Action:"));
        else if (s.StartsWith("Publishers:", StringComparison.OrdinalIgnoreCase))
        {
            foreach (var p in After("Publishers:").Split(' ', StringSplitOptions.RemoveEmptyEntries))
                if (r.Publishers.Count < 200) r.Publishers.Add(Clean(p));
        }
        else if (s.StartsWith("Use Private DNS:", StringComparison.OrdinalIgnoreCase)) r.PrivateDns = Bool(After("Use Private DNS:"));
        else if (s.StartsWith("Trust Self Signed Certs:", StringComparison.OrdinalIgnoreCase)) r.TrustSelfSigned = Bool(After("Trust Self Signed Certs:"));
        else if (r.Destination.Length == 0 && DestRe.Match(s) is { Success: true } d)
        {
            r.Destination = Clean(d.Groups["dest"].Value);
            r.Ports.AddRange(ParsePorts(d.Groups["body"].Value));
            if (d.Groups["n"].Success && int.TryParse(d.Groups["n"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var np)) r.DeclaredPorts = np;
        }
    }

    private static bool? Bool(string s) => s.Trim().ToLowerInvariant() switch { "true" or "1" or "yes" => true, "false" or "0" or "no" => false, _ => null };

    private static string Unbracket(string s) => s.Length >= 2 && s[0] == '[' && s[^1] == ']' ? s[1..^1] : s;

    private void Commit(NpaRule r, List<NpaRule> batch)
    {
        if (r.Destination.Length == 0 && r.Policy.Length == 0 && r.App.Length == 0) return;
        if (_totalRules >= 200_000) return;
        _totalRules++;
        batch.Add(r);
    }

    private void AddBuild(Match m, DateTime t, List<NpaRule> batch)
    {
        int I(string g) => int.TryParse(m.Groups[g].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : 0;
        var bytes = long.TryParse(m.Groups["b"].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var bb) ? bb : 0;
        // o mesmo npadebuglog em dois pacotes conta uma vez
        var key = t.ToString("O", CultureInfo.InvariantCulture) + "|" + m.Groups["v"].Value + "|" + bytes;
        if (_builds.ContainsKey(key)) return;
        var b = new NpaBuild
        {
            Time = t, Version = I("v"), Bytes = bytes, User = SafeText.Printable(m.Groups["u"].Value),
            HostRules = I("h"), DomainRules = I("d"), SubnetRules = I("s"),
        };
        b.Rules.AddRange(batch);
        _builds[key] = b;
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

    private bool FirstTime(string line) => _seenLines.Count < 1_000_000 ? _seenLines.Add(line) : !_seenLines.Contains(line);

    private void OnLine(DateTime t, string line, List<NpaRule> batch)
    {
        if (line.Contains("SRP live", StringComparison.Ordinal) && SrpLiveRe.Match(line) is { Success: true } s)
        {
            if (FirstTime(line) && int.TryParse(s.Groups[1].Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var st) && _info.Pulls.Count < 20000) _info.Pulls.Add((t, st));
            return;
        }
        if (line.Contains("Getting policy rule", StringComparison.Ordinal))
        {
            if (LookupRe.Match(line) is { Success: true } lk && FirstTime(line)) Lookup(t, lk);
            return;
        }
        if (line.Contains("Tunnel DNS", StringComparison.OrdinalIgnoreCase))
        {
            if (TunnelDnsRe.Match(line) is { Success: true } dn && FirstTime(line))
            {
                var h = Clean(dn.Groups["host"].Value).TrimEnd('.');
                if (h.Length > 0 && (_info.TunnelDns.Count < 5000 || _info.TunnelDns.ContainsKey(h))) _info.TunnelDns[h] = _info.TunnelDns.GetValueOrDefault(h) + 1;
            }
            return;
        }
        if (line.Contains("Rule Name:", StringComparison.OrdinalIgnoreCase) && LegacyRuleRe.Match(line) is { Success: true } hr)
        {
            var r = new NpaRule { Policy = Clean(hr.Groups["name"].Value), Destination = Clean(hr.Groups["host"].Value), Action = hr.Groups["act"].Value.Trim(), Time = t };
            r.Ports.AddRange(ParsePorts(hr.Groups["body"].Value));
            Commit(r, batch);
            return;
        }
        if (line.Contains("Added protocols", StringComparison.OrdinalIgnoreCase) && AddedRe.Match(line) is { Success: true } ad)
        {
            string? host = null;
            var r = new NpaRule { Time = t, Action = "forward" };
            foreach (var p in ad.Groups["body"].Value.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (host is null && FirstPortRe.Match(p) is { Success: true } f)
                {
                    host = Clean(f.Groups["host"].Value);
                    if (Port(f.Groups["p"].Value, f.Groups["r"].Value) is NpaPort np) r.Ports.Add(np);
                }
                else if (PortRe.Match(p) is { Success: true } pm && Port(pm.Groups["p"].Value, pm.Groups["r"].Value) is NpaPort np2 && !r.Ports.Contains(np2)) r.Ports.Add(np2);
            }
            if (host is null) { Other(t, line); return; }
            r.Destination = host;
            Commit(r, batch);
            return;
        }
        if (PolicyLike.IsMatch(line) && FirstTime(line)) Other(t, line);
    }

    private void Lookup(DateTime t, Match lk)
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

    private static string Clean(string s) => SafeText.Printable(s).Trim().Trim(',', ';', '"', '\'');

    private static string ProtoName(string p) => p.ToLowerInvariant() switch
    {
        "6" or "tcp" => "TCP", "17" or "udp" => "UDP", "1" or "icmp" => "ICMP", "any" or "0" or "*" => "ANY", var x => x.ToUpperInvariant(),
    };

    private static NpaPort? Port(string proto, string range)
    {
        var r = range.Replace(" ", "", StringComparison.Ordinal);
        if (r == "*") return new NpaPort(ProtoName(proto), 0, 65535);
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

    private static readonly Regex AppContainerKey = new(@"private.?app|npa.?app|app.?segment|privateapps", Opt);
    private static readonly string[] NameKeys = { "app_name", "appName", "name", "display_name", "displayName" };
    private static readonly string[] HostKeys = { "host", "hosts", "hostname", "domain", "domains", "fqdn", "address", "addresses", "ip", "ips", "destination", "destinations" };
    private static readonly string[] PortKeys = { "protocols", "protocol", "ports", "port", "port_ranges" };

    /// <summary>Procura, nos arquivos de configuração, listas de aplicações privadas (nome, hosts, portas).</summary>
    public void OnJson(string file, JsonElement root)
    {
        var budget = 20000;
        Walk(file, root, 0, ref budget);
    }

    private void Walk(string file, JsonElement e, int depth, ref int budget)
    {
        if (depth > 12 || --budget <= 0) return;
        if (e.ValueKind == JsonValueKind.Object)
        {
            foreach (var p in e.EnumerateObject())
            {
                if (p.Value.ValueKind == JsonValueKind.Array && AppContainerKey.IsMatch(p.Name))
                    foreach (var item in p.Value.EnumerateArray()) TryApp(file, item);
                else Walk(file, p.Value, depth + 1, ref budget);
            }
        }
        else if (e.ValueKind == JsonValueKind.Array)
            foreach (var item in e.EnumerateArray()) Walk(file, item, depth + 1, ref budget);
    }

    private void TryApp(string file, JsonElement item)
    {
        if (item.ValueKind != JsonValueKind.Object || _jsonRules.Count >= 20000) return;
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
        {
            var r = new NpaRule { App = name is null ? "" : Clean(name), Destination = Clean(h), Source = file, Action = "forward" };
            r.Ports.AddRange(ports);
            _jsonRules.Add(r);
        }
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

    private static List<NpaRule> Distinct(IEnumerable<NpaRule> rules)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        return rules.Where(r => seen.Add(r.Key)).ToList();
    }

    public NpaPolicyInfo Finish()
    {
        var info = _info;
        info.Pulls.Sort((a, b) => a.Time.CompareTo(b.Time));
        var builds = _builds.Values.OrderBy(b => b.Time).ToList();
        foreach (var tail in _tails.OrderBy(t => t[0].Time))
        {
            var last = tail.Max(r => r.Time) ?? DateTime.MinValue;
            // a montagem que fecha logo depois e ficou com menos regras do que declarou é a continuação
            var next = builds.FirstOrDefault(b => !b.Incomplete && b.Time >= last && b.Time - last <= TimeSpan.FromMinutes(2) && b.Rules.Count < b.Total);
            if (next != null) { next.Rules.InsertRange(0, tail); continue; }
            builds.Add(new NpaBuild
            {
                Time = last, Incomplete = true,
                HostRules = tail.Count(r => r.Kind == "Host"), DomainRules = tail.Count(r => r.Kind == "Domínio"), SubnetRules = tail.Count(r => r.Kind == "Sub-rede"),
            });
            builds[^1].Rules.AddRange(tail);
        }
        info.Builds.AddRange(builds.OrderBy(b => b.Time));
        // diferença de cada montagem para a anterior
        for (var i = 1; i < info.Builds.Count; i++)
        {
            var prev = Distinct(info.Builds[i - 1].Rules).Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
            var cur = Distinct(info.Builds[i].Rules).Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
            if (prev.Count == 0 || cur.Count == 0) continue;
            info.Builds[i].Added = cur.Count(k => !prev.Contains(k));
            info.Builds[i].Removed = prev.Count(k => !cur.Contains(k));
        }
        var withRules = info.Builds.Where(b => b.Rules.Count > 0 && !b.Incomplete).ToList();
        if (withRules.Count == 0) withRules = info.Builds.Where(b => b.Rules.Count > 0).ToList();
        if (withRules.Count > 0)
        {
            var latest = Distinct(withRules[^1].Rules);
            info.LastUpdate = withRules[^1].Time;
            var keys = latest.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
            info.Rules.AddRange(latest.OrderBy(r => r.Policy, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.App, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Destination, StringComparer.OrdinalIgnoreCase));
            // última mudança: a montagem mais recente que difere da anterior
            for (var i = withRules.Count - 1; i > 0; i--)
            {
                var curRules = Distinct(withRules[i].Rules);
                var prevRules = Distinct(withRules[i - 1].Rules);
                var curKeys = curRules.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
                var prevKeys = prevRules.Select(r => r.Key).ToHashSet(StringComparer.Ordinal);
                if (curKeys.SetEquals(prevKeys)) continue;
                info.Added.AddRange(curRules.Where(r => !prevKeys.Contains(r.Key)));
                info.Removed.AddRange(prevRules.Where(r => !curKeys.Contains(r.Key)));
                info.LastChange = withRules[i].Time;
                info.ChangeBefore = withRules[i - 1].Time;
                break;
            }
            // regras que só aparecem em montagens anteriores
            var old = new Dictionary<string, NpaRule>(StringComparer.Ordinal);
            foreach (var b in withRules.Take(withRules.Count - 1))
                foreach (var r in b.Rules)
                    if (!keys.Contains(r.Key)) old[r.Key] = r;
            foreach (var r in old.Values.OrderBy(r => r.Policy, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.App).ThenBy(r => r.Destination).Take(20000))
            {
                r.Current = false;
                info.Rules.Add(r);
            }
        }
        info.Rules.AddRange(_jsonRules);

        // agrupamento por política + aplicação
        foreach (var g in info.Rules.GroupBy(r => r.Policy + "\u0001" + r.App + "\u0001" + r.Current, StringComparer.OrdinalIgnoreCase))
        {
            var f = g.First();
            var app = new NpaApp { Policy = f.Policy, Name = f.App, Current = f.Current };
            foreach (var r in g)
            {
                if (!app.Destinations.Contains(r.Destination, StringComparer.OrdinalIgnoreCase)) app.Destinations.Add(r.Destination);
                foreach (var p in r.Ports) if (!app.Ports.Contains(p)) app.Ports.Add(p);
                if (r.Action.Length > 0) app.Actions.Add(r.Action);
                app.Kinds.Add(r.Kind);
                foreach (var p in r.Publishers) app.Publishers.Add(p);
                app.PrivateDns ??= r.PrivateDns;
                app.Truncated |= r.PortsTruncated;
            }
            info.Apps.Add(app);
        }
        info.Apps.Sort((a, b) => a.Current != b.Current ? (a.Current ? -1 : 1)
            : string.Compare(a.Policy, b.Policy, StringComparison.OrdinalIgnoreCase) is var c and not 0 ? c
            : string.Compare(a.Name, b.Name, StringComparison.OrdinalIgnoreCase));

        var current = info.CurrentRules.ToList();
        foreach (var l in _lookups.Values.OrderByDescending(l => l.Count))
        {
            var cover = current.Where(r => !r.IsCatchAll && HostMatches(r.Destination, l.Host) && (r.Ports.Count == 0 || r.Ports.Any(p => p.Covers(l.Proto, l.Port)))).ToList();
            if (cover.Count > 0)
            {
                var r = cover[0];
                l.MatchedApp = (r.App.Length > 0 ? r.App : r.Policy.Length > 0 ? r.Policy : r.Destination) + (r.Action.Length > 0 && !r.Action.Equals("forward", StringComparison.OrdinalIgnoreCase) ? $" ({r.ActionText})" : "");
            }
            else if (current.FirstOrDefault(r => !r.IsCatchAll && r.PortsTruncated && HostMatches(r.Destination, l.Host)) is NpaRule partial)
                l.MatchedApp = $"talvez {(partial.App.Length > 0 ? partial.App : partial.Destination)} (o log lista só parte das portas da regra)";
            else l.DefaultDrop = current.Any(r => r.IsCatchAll && NpaPolicy.IsBlock(r.Action));
            info.Lookups.Add(l);
        }
        info.Intercepts.AddRange(_intercepts.Values.OrderBy(i => i.Proto).ThenBy(i => i.Network, StringComparer.OrdinalIgnoreCase));
        info.Other.AddRange(_other.Values.OrderByDescending(o => o.Count));
        return info;
    }

    // ------------------------------------------------------------------ correspondência de destino

    /// <summary>O destino (nome ou IP) está coberto pela regra (nome exato, curinga, IP, rede CIDR ou faixa)?</summary>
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
        "forward" => "encaminhar (permitido)",
        "allow" or "permit" => "permitir",
        "drop" => "descartar (bloqueado)",
        "block" or "deny" => "bloquear",
        "remediate" => "remediar (alerta ao usuário)",
        "" => "—",
        var x => x,
    };

    public static bool IsBlock(string action) => action.ToLowerInvariant() is "drop" or "block" or "deny";

    /// <summary>Regras atuais (exceto a regra genérica “*”) que cobrem o domínio ou IP informado.</summary>
    public static List<NpaRule> RulesFor(NpaPolicyInfo p, string domain) =>
        p.CurrentRules.Where(r => !r.IsCatchAll && NpaPolicyCollector.HostMatches(r.Destination, domain)).ToList();

    /// <summary>Regras que só existiam em políticas anteriores e cobriam o destino.</summary>
    public static List<NpaRule> OldRulesFor(NpaPolicyInfo p, string domain) =>
        p.Rules.Where(r => !r.Current && !r.IsCatchAll && NpaPolicyCollector.HostMatches(r.Destination, domain)).ToList();
}
