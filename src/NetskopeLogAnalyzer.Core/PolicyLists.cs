using System.Text.Json;

namespace NetskopeLogAnalyzer.Core;

/// <summary>Uma lista de política entregue ao cliente (exceções, bypass, steering…), pronta para virar tabela.</summary>
public sealed class PolicyList
{
    public required string Title { get; init; }
    public required string Source { get; init; }
    public string Description { get; init; } = "";
    public required string[] Headers { get; init; }
    public List<string[]> Rows { get; } = new();
}

/// <summary>
/// Monta, a partir dos arquivos de configuração do pacote, as listas de política que o tenant entregou ao cliente:
/// domínios e redes em exceção (dentro e fora da empresa), fail-close, categorias em bypass, apps com certificado fixo,
/// política de túnel, domínios sobrepostos e o que o steering manda pelo túnel.
/// As políticas de Real-time Protection (web/SaaS) ficam no tenant e não vêm no pacote.
/// </summary>
public static class PolicyLists
{
    private const int MaxRows = 5000;

    public static void Build(AnalysisResult r, IReadOnlyDictionary<string, JsonElement> json)
    {
        if (Get(json, "nsexception.json") is JsonElement ex) Exceptions(r, ex);
        if (Get(json, "nsbypasscat.json") is JsonElement bc) ByLocation(r, bc, "webcat_ids", "Categorias web em bypass", "nsbypasscat.json",
            "Categorias (ID da categoria no tenant) cujo tráfego não passa pelo túnel.", "Categoria (ID)");
        if (Get(json, "nsbypass.json") is JsonElement bp) ByLocation(r, bp, "certPinnedAppList", "Apps com certificado fixo (cert pinning)", "nsbypass.json",
            "Aplicações que não aceitam inspeção TLS e ficam em bypass ou bloqueio.", "Aplicação");
        if (Get(json, "nstunnelpolicy.json") is JsonElement tp) TunnelPolicy(r, tp);
        if (Get(json, "nsoverlap.json") is JsonElement ov) Overlap(r, ov);
        if (Get(json, "nssteering.json") is JsonElement st) Steering(r, st);
    }

    private static JsonElement? Get(IReadOnlyDictionary<string, JsonElement> json, string name) =>
        json.TryGetValue(name, out var e) && e.ValueKind == JsonValueKind.Object ? e : null;

    private static string Text(JsonElement v) => v.ValueKind switch
    {
        JsonValueKind.String => SafeText.Printable(v.GetString() ?? ""),
        JsonValueKind.Object => string.Join("; ", v.EnumerateObject().Select(p => p.Name + "=" + Text(p.Value))),
        JsonValueKind.Array => string.Join(", ", v.EnumerateArray().Select(Text)),
        JsonValueKind.Null => "",
        _ => v.GetRawText(),
    };

    /// <summary>Seções de local (“On Prem”, “Off Prem”) de um arquivo; sem elas, o próprio arquivo.</summary>
    private static List<(string Location, JsonElement Body)> Locations(JsonElement root)
    {
        var list = root.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Object && p.Name.Contains("Prem", StringComparison.OrdinalIgnoreCase))
            .Select(p => (Location(p.Name), p.Value)).ToList();
        if (list.Count == 0) list.Add(("Qualquer local", root));
        return list;
    }

    private static string Location(string name) => name.Replace(" ", "", StringComparison.Ordinal).ToLowerInvariant() switch
    {
        "onprem" => "Dentro da empresa (On Prem)",
        "offprem" => "Fora da empresa (Off Prem)",
        _ => name,
    };

    /// <summary>Valores que aparecem em uma ou mais seções de local, com colunas de presença por local.</summary>
    private static void Merge(AnalysisResult r, string title, string source, string description, string[] firstHeaders,
        IEnumerable<(string Location, string[] Values)> items)
    {
        var all = items.ToList();
        if (all.Count == 0) return;
        var locs = all.Select(i => i.Location).Distinct().OrderBy(l => l.StartsWith("Dentro", StringComparison.Ordinal) ? 0 : 1).ToList();
        var rows = new Dictionary<string, (string[] Values, HashSet<string> Locs)>(StringComparer.OrdinalIgnoreCase);
        foreach (var (loc, values) in all)
        {
            var key = string.Join("\u0001", values);
            if (!rows.TryGetValue(key, out var row)) { if (rows.Count >= MaxRows) continue; row = (values, new HashSet<string>()); rows[key] = row; }
            row.Locs.Add(loc);
        }
        var list = new PolicyList
        {
            Title = title, Source = source, Description = description,
            Headers = locs.Count > 1 || locs[0] != "Qualquer local" ? firstHeaders.Concat(locs.Select(Short)).ToArray() : firstHeaders,
        };
        foreach (var (values, set) in rows.Values.OrderBy(v => v.Values[0], StringComparer.OrdinalIgnoreCase))
            list.Rows.Add(list.Headers.Length > firstHeaders.Length ? values.Concat(locs.Select(l => set.Contains(l) ? "sim" : "—")).ToArray() : values);
        r.PolicyLists.Add(list);
    }

    private static string Short(string loc) => loc.StartsWith("Dentro", StringComparison.Ordinal) ? "On Prem" : loc.StartsWith("Fora", StringComparison.Ordinal) ? "Off Prem" : loc;

    private static void Exceptions(AnalysisResult r, JsonElement root)
    {
        var locs = Locations(root);
        var names = new List<(string, string[])>();
        var ips = new List<(string, string[])>();
        var protos = new List<(string, string[])>();
        foreach (var (loc, body) in locs)
        {
            if (body.TryGetProperty("names", out var n) && n.ValueKind == JsonValueKind.Array)
                foreach (var x in n.EnumerateArray()) names.Add((loc, new[] { Text(x) }));
            if (body.TryGetProperty("ips", out var i) && i.ValueKind == JsonValueKind.Array)
                foreach (var x in i.EnumerateArray())
                    ips.Add((loc, x.ValueKind == JsonValueKind.Object
                        ? new[] { x.TryGetProperty("value", out var v) ? Text(v) : Text(x), x.TryGetProperty("type", out var t) ? IpType(Text(t)) : "—" }
                        : new[] { Text(x), "—" }));
            if (body.TryGetProperty("protocols", out var p) && p.ValueKind == JsonValueKind.Object)
                foreach (var x in p.EnumerateObject()) protos.Add((loc, new[] { x.Name, Text(x.Value) }));
        }
        Merge(r, "Exceções — domínios", "nsexception.json", "Domínios que não passam pelo túnel do Netskope (vão direto).", new[] { "Domínio" }, names);
        Merge(r, "Exceções — IPs e redes", "nsexception.json", "Endereços e redes que não passam pelo túnel.", new[] { "Endereço / rede", "Tipo" }, ips);
        Merge(r, "Exceções — protocolos e portas", "nsexception.json", "Protocolos/portas em exceção.", new[] { "Item", "Valor" }, protos);
        if (root.TryGetProperty("fail_close", out var fc) && fc.ValueKind == JsonValueKind.Object)
        {
            var fcl = new List<(string, string[])>();
            foreach (var p in fc.EnumerateObject())
                if (p.Value.ValueKind == JsonValueKind.Array)
                    foreach (var x in p.Value.EnumerateArray()) fcl.Add(("Qualquer local", new[] { Text(x.ValueKind == JsonValueKind.Object && x.TryGetProperty("value", out var v) ? v : x), p.Name == "ips" ? "IP / rede" : "Domínio" }));
            Merge(r, "Fail-close — exceções", "nsexception.json", "Destinos liberados mesmo com o fail-close ativo (cliente sem túnel).", new[] { "Destino", "Tipo" }, fcl);
        }
    }

    private static string IpType(string t) => t.ToLowerInvariant() switch
    {
        "local-subnet" => "rede local",
        "ip" or "ipv4" => "IP",
        "cidr" or "subnet" => "rede",
        "local-range" => "faixa local",
        "range" => "faixa",
        _ => t,
    };

    private static void ByLocation(AnalysisResult r, JsonElement root, string key, string title, string source, string description, string header)
    {
        var items = new List<(string, string[])>();
        foreach (var (loc, body) in Locations(root))
            if (body.TryGetProperty(key, out var a) && a.ValueKind == JsonValueKind.Array)
                foreach (var x in a.EnumerateArray()) items.Add((loc, new[] { Text(x) }));
        // o arquivo repete a lista na raiz (sem local): só usa se não houver seções de local
        if (items.Count == 0 && root.TryGetProperty(key, out var top) && top.ValueKind == JsonValueKind.Array)
            foreach (var x in top.EnumerateArray()) items.Add(("Qualquer local", new[] { Text(x) }));
        Merge(r, title, source, description, new[] { header }, items);
    }

    private static void TunnelPolicy(AnalysisResult r, JsonElement root)
    {
        var items = new List<(string, string[])>();
        foreach (var p in root.EnumerateObject().Where(p => p.Value.ValueKind == JsonValueKind.Array))
            foreach (var x in p.Value.EnumerateArray()) items.Add(("Qualquer local", new[] { Text(x) }));
        Merge(r, "Política de túnel", "nstunnelpolicy.json", "Apps e domínios que o cliente bloqueia ou deixa fora do túnel por política.", new[] { "Regra" }, items);
    }

    private static void Overlap(AnalysisResult r, JsonElement root)
    {
        if (!root.TryGetProperty("overlappingDomainList", out var o) || o.ValueKind != JsonValueKind.Object) return;
        var list = new PolicyList { Title = "Domínios sobrepostos", Source = "nsoverlap.json", Description = "Grupos de domínios que aparecem em mais de uma regra (o cliente trata o grupo junto).", Headers = new[] { "Grupo", "Domínios" } };
        foreach (var g in o.EnumerateObject()) list.Rows.Add(new[] { g.Name, Text(g.Value) });
        if (list.Rows.Count > 0) r.PolicyLists.Add(list);
    }

    private static void Steering(AnalysisResult r, JsonElement root)
    {
        if (root.TryGetProperty("domains", out var d) && d.ValueKind == JsonValueKind.Array && d.GetArrayLength() > 0)
        {
            var l = new PolicyList { Title = "Domínios do próprio Netskope no steering", Source = "nssteering.json", Description = "Domínios do tenant e do serviço que o cliente trata de forma especial no steering.", Headers = new[] { "Domínio" } };
            foreach (var x in d.EnumerateArray()) l.Rows.Add(new[] { Text(x) });
            r.PolicyLists.Add(l);
        }
        if (root.TryGetProperty("onprem_labels", out var labels) && labels.ValueKind == JsonValueKind.Array && labels.GetArrayLength() > 0)
        {
            var l = new PolicyList { Title = "Detecção on-prem (rótulos)", Source = "nssteering.json", Description = "Como o cliente decide se está dentro da empresa.", Headers = new[] { "Rótulo", "Configuração" } };
            foreach (var x in labels.EnumerateArray())
            {
                var name = x.ValueKind == JsonValueKind.Object && x.TryGetProperty("name", out var n) ? Text(n) : "—";
                var cfg = x.ValueKind == JsonValueKind.Object && x.TryGetProperty("config", out var c) && c.TryGetProperty("onpremcheck", out var oc)
                    ? string.Join("; ", oc.EnumerateObject().Where(p => Text(p.Value).Length > 0).Select(p => p.Name.Replace("onprem_", "", StringComparison.Ordinal) + "=" + Text(p.Value)))
                    : Text(x);
                l.Rows.Add(new[] { name, cfg });
            }
            r.PolicyLists.Add(l);
        }
        if (root.TryGetProperty("domain_ports", out var dp) && dp.ValueKind == JsonValueKind.Object && dp.EnumerateObject().Any())
        {
            var l = new PolicyList { Title = "Portas por domínio no steering", Source = "nssteering.json", Description = "Portas não padrão que o steering trata para cada domínio.", Headers = new[] { "Domínio", "Portas" } };
            foreach (var p in dp.EnumerateObject()) l.Rows.Add(new[] { p.Name, Text(p.Value) });
            r.PolicyLists.Add(l);
        }
    }
}
