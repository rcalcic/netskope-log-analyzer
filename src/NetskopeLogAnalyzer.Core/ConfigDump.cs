using System.Text.Json;
using System.Text.RegularExpressions;

namespace NetskopeLogAnalyzer.Core;

/// <summary>Uma chave de um arquivo de configuração do pacote, com o caminho completo (ex.: clientConfig.clientUpdate.allowAutoUpdate).</summary>
public sealed record ConfigEntry(string Key, string Value, bool Masked = false);

/// <summary>Um arquivo de configuração do pacote (nsconfig.json, nssteering.json, nsexception.json…) com todas as chaves.</summary>
public sealed class ConfigFile
{
    public required string Name { get; init; }
    /// <summary>O que o arquivo guarda, quando conhecido.</summary>
    public string Purpose { get; set; } = "";
    public List<ConfigEntry> Entries { get; } = new();
    public bool Truncated { get; set; }
    public string? Error { get; set; }
}

/// <summary>
/// Achata todos os arquivos de configuração do pacote em chave → valor, sem omitir nada além de segredos:
/// tokens, chaves, senhas e certificados aparecem mascarados (o relatório pode ser copiado e compartilhado).
/// </summary>
public static class ConfigDump
{
    public const int MaxEntriesPerFile = 5000;

    private static readonly Regex SecretKey = new(@"token|secret|passw|pwd|private.?key|api.?key|orgkey|userkey|org_key|user_key|(?:^|[_.-])otp|cookie|session.?id|authorization|bearer|credential|enc.?key|signature|hmac|salt",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled);

    private static readonly Dictionary<string, string> Purposes = new(StringComparer.OrdinalIgnoreCase)
    {
        ["nsconfig.json"] = "Configuração do cliente publicada no tenant (perfil, túnel, atualização, Private Access, DEM, postura).",
        ["nsconfig.json.bak"] = "Cópia anterior da configuração do cliente.",
        ["nssteering.json"] = "Configuração de steering: o que vai pelo túnel, Private Access dentro/fora da empresa, detecção on-prem.",
        ["nsexception.json"] = "Exceções do steering (domínios, IPs e redes que não passam pelo túnel).",
        ["nsbypass.json"] = "Apps com certificado fixo (cert pinning) em bypass ou bloqueio.",
        ["nsbypasscat.json"] = "Categorias web em bypass.",
        ["nsoverlap.json"] = "Domínios que aparecem em mais de uma regra (domínios sobrepostos).",
        ["nstunnelpolicy.json"] = "Política de túnel: apps e domínios em bypass ou bloqueio pelo cliente.",
        ["nsuser.conf"] = "Estado do usuário no cliente (registro, fail-close, preferências).",
        ["nsbranding.json"] = "Identificação do usuário/tenant usada para inicializar o cliente.",
        ["nsdcconfig.json"] = "Classificação do dispositivo (Managed/Unmanaged).",
        ["devicesettings.json"] = "Ajustes do dispositivo (steering dinâmico, SD-WAN).",
        ["eventcache.json"] = "Eventos de status do cliente guardados para envio.",
    };

    public static void Build(AnalysisResult r, IReadOnlyDictionary<string, JsonElement> json, IReadOnlyDictionary<string, string> errors)
    {
        foreach (var (name, root) in json.OrderBy(k => Order(k.Key)).ThenBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            var f = new ConfigFile { Name = name, Purpose = PurposeOf(name) };
            Flatten(f, root, "");
            r.ConfigFiles.Add(f);
        }
        foreach (var (name, err) in errors.Where(e => !json.ContainsKey(e.Key)).OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase))
            r.ConfigFiles.Add(new ConfigFile { Name = name, Purpose = PurposeOf(name), Error = err });
    }

    private static int Order(string name) => name.StartsWith("ns", StringComparison.OrdinalIgnoreCase) ? 0 : name.StartsWith("npa", StringComparison.OrdinalIgnoreCase) ? 1 : 2;

    private static string PurposeOf(string name) =>
        Purposes.TryGetValue(name, out var p) ? p
        : name.Contains("npa", StringComparison.OrdinalIgnoreCase) || name.Contains("private", StringComparison.OrdinalIgnoreCase) ? "Configuração do Private Access."
        : "";

    private static void Flatten(ConfigFile f, JsonElement e, string path)
    {
        if (f.Entries.Count >= MaxEntriesPerFile) { f.Truncated = true; return; }
        switch (e.ValueKind)
        {
            case JsonValueKind.Object:
                var any = false;
                foreach (var p in e.EnumerateObject())
                {
                    any = true;
                    Flatten(f, p.Value, path.Length == 0 ? p.Name : path + "." + p.Name);
                    if (f.Truncated) return;
                }
                if (!any) Add(f, path, "{ } (vazio)");
                break;
            case JsonValueKind.Array:
                var n = e.GetArrayLength();
                if (n == 0) { Add(f, path, "[ ] (vazio)"); break; }
                // listas de valores simples ficam numa linha só (ex.: lista de domínios)
                if (e.EnumerateArray().All(x => x.ValueKind is JsonValueKind.String or JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False or JsonValueKind.Null))
                {
                    var items = e.EnumerateArray().Select(Scalar).ToList();
                    var shown = items.Take(200).ToList();
                    Add(f, path, $"({n}) " + string.Join(", ", shown) + (n > shown.Count ? $", … (+{n - shown.Count})" : ""));
                    break;
                }
                var i = 0;
                foreach (var x in e.EnumerateArray())
                {
                    Flatten(f, x, $"{path}[{i++}]");
                    if (f.Truncated) return;
                }
                break;
            default:
                Add(f, path, Scalar(e));
                break;
        }
    }

    private static string Scalar(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString() ?? "",
        JsonValueKind.Null => "null",
        _ => e.GetRawText(),
    };

    private static void Add(ConfigFile f, string key, string value)
    {
        var leaf = Regex.Replace(key, @"\[\d+\]$", "");
        leaf = leaf[(leaf.LastIndexOf('.') + 1)..];
        value = SafeText.Printable(value);
        var secret = (SecretKey.IsMatch(leaf) && value.Length > 0 && value is not ("null" or "true" or "false" or "0" or "1"))
                     || value.Contains("-----BEGIN", StringComparison.Ordinal);
        if (secret) { f.Entries.Add(new ConfigEntry(key, $"•••• (oculto, {value.Length} caracteres)", true)); return; }
        if (value.Length > 2000) value = value[..2000] + "…";
        f.Entries.Add(new ConfigEntry(key, value));
    }
}
