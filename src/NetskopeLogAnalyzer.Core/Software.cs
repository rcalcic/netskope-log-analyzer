using System.Text.RegularExpressions;

namespace NetskopeLogAnalyzer.Core;

/// <summary>Software relevante encontrado em execução na foto de processos do pacote.</summary>
public sealed record DetectedSoftware(string Category, string Name, string Processes, int Instances, double MemMb, double? CpuSharePct, string Note);

/// <summary>
/// Reconhece, pela lista de processos do pacote (ps no Linux/macOS, tasklist no Windows), o software que costuma
/// interagir com o Netskope: EDR/antivírus, outras VPNs/ZTNA, contêineres, gestão de TI, acesso remoto,
/// colaboração e navegadores.
/// </summary>
public static class SoftwareCatalog
{
    private sealed record Entry(string Category, string Name, Regex Re, string Note);

    public const string Security = "Segurança (EDR/antivírus)", Vpn = "VPN / acesso remoto à rede", Containers = "Contêineres e virtualização",
        Management = "Gestão de TI e identidade", RemoteAccess = "Acesso remoto à máquina", Collab = "Chamadas e colaboração", Browsers = "Navegadores";

    private static Entry E(string cat, string name, string pattern, string note) =>
        new(cat, name, new Regex("^(?:" + pattern + ")(?:\\.exe)?:?$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant), note);

    private static readonly Entry[] Catalog =
    {
        E(Security, "CrowdStrike Falcon", "falcond|falcon-sensor.*|falcon-fxpredict|falcon-kmod.*|CSFalconService|CSFalconContainer", "EDR. Inspeciona processos e rede e pode disputar CPU com o Netskope; confirme as exclusões mútuas (stAgentSvc e o sensor)."),
        E(Security, "Microsoft Defender", "mdatp|wdavdaemon|MsMpEng|MsSense|SenseIR", "Antivírus/EDR. A proteção de rede do Defender e o Netskope inspecionam o mesmo tráfego."),
        E(Security, "SentinelOne", "sentinelone|SentinelAgent|SentinelServiceHost|s1-agent", "EDR. Verifique exclusões para o Netskope Client."),
        E(Security, "Sophos", "sophos.*|SophosFS|SAVService|SEDService", "Antivírus/EDR; o filtro web do Sophos conflita com o steering do Netskope."),
        E(Security, "Trend Micro", "ds_agent|TmListen|PccNTMon|coreServiceShell", "Antivírus/EDR."),
        E(Security, "Carbon Black", "cbagentd|RepMgr|cb\\.exe|cbdaemon", "EDR."),
        E(Security, "ESET", "esets.*|ekrn|egui", "Antivírus; a proteção de acesso à web do ESET também intercepta HTTPS."),
        E(Security, "Kaspersky", "kesl|klnagent|avp|avpui", "Antivírus; a verificação de conexões seguras intercepta HTTPS."),
        E(Security, "Wazuh", "wazuh-.*|ossec-.*", "Agente de monitoramento de segurança."),
        E(Security, "Elastic Agent", "elastic-agent|elastic-endpoint", "Agente de segurança/observabilidade."),
        E(Security, "osquery", "osqueryd", "Inventário e telemetria de segurança."),
        E(Vpn, "FortiClient", "fortitray|fortitraylauncher|fctsched|forticlient|FortiClient|FortiSSLVPNdaemon|FortiTray|FCDBLog|fortivpn|openfortivpn", "VPN/agente Fortinet. Com o túnel ativo junto do Netskope, rotas e DNS entram em conflito; o agente parado ainda pode deixar interfaces e DNS para trás."),
        E(Vpn, "Cisco AnyConnect / Secure Client", "vpnagentd|vpnagent|vpnui|csc_ui", "VPN concorrente: o túnel ativo leva rotas e DNS do Netskope."),
        E(Vpn, "Palo Alto GlobalProtect", "PanGPS|PanGPA|gpd|globalprotect", "VPN/ZTNA concorrente."),
        E(Vpn, "Zscaler", "ZSATunnel|ZSAService|zsaservice|zstunnel", "ZTNA/proxy concorrente: dois agentes de steering na mesma máquina não funcionam juntos."),
        E(Vpn, "Cloudflare WARP", "warp-svc|warp-taskbar|Cloudflare WARP", "Túnel concorrente."),
        E(Vpn, "OpenVPN", "openvpn|openvpn-gui|openvpnserv", "VPN concorrente."),
        E(Vpn, "WireGuard", "wireguard|wg-quick|wg-crypt-.*", "VPN concorrente."),
        E(Vpn, "Tailscale", "tailscaled|tailscale-ipn", "VPN mesh: cria rotas 100.64/10 e DNS próprio (MagicDNS)."),
        E(Containers, "Docker", "dockerd|docker-proxy|containerd|com\\.docker\\..*|Docker Desktop", "Cria redes bridge (172.17+ por padrão) que podem sobrepor redes corporativas, e os contêineres não confiam na CA do Netskope sem configuração."),
        E(Containers, "Podman", "podman|conmon", "Contêineres: mesma questão de CA e redes que o Docker."),
        E(Containers, "VirtualBox", "VBoxSVC|VBoxHeadless|VirtualBoxVM|VBoxClient", "Máquinas virtuais com rede NAT/bridge: o tráfego delas passa pelo Netskope do host de forma diferente."),
        E(Containers, "VMware", "vmware.*|vmnat|vmnetdhcp|vmware-authd", "Máquinas virtuais com adaptadores de rede próprios."),
        E(Containers, "KVM/QEMU", "qemu-system-.*|libvirtd", "Máquinas virtuais com bridge virbr0 (192.168.122.0/24)."),
        E(Management, "SSSD (Active Directory/LDAP)", "sssd|sssd_be|sssd_nss|sssd_pam|sssd_pac", "Máquina ligada ao domínio: logins e DNS do domínio dependem da rede corporativa."),
        E(Management, "GLPI Agent", "glpi-agent|glpi-agent \\(tag.*", "Inventário de TI."),
        E(Management, "FusionInventory", "fusioninventory-agent", "Inventário de TI."),
        E(Management, "Microsoft Intune", "intune-portal|intune-agent|microsoft-identity-broker|IntuneManagementExtension", "Gestão de dispositivo (MDM) e identidade."),
        E(Management, "Landscape", "landscape-client|landscape-monitor", "Gestão de Ubuntu."),
        E(Management, "Salt/Puppet/Chef", "salt-minion|puppet|chef-client", "Gerência de configuração."),
        E(Management, "ManageEngine", "dcagentservice|dcagenttrayicon|uemsagent", "Gestão de endpoints."),
        E(RemoteAccess, "xrdp", "xrdp|xrdp-sesman", "Servidor RDP local: sessões remotas também passam pelo Netskope."),
        E(RemoteAccess, "AnyDesk", "anydesk|AnyDesk", "Acesso remoto."),
        E(RemoteAccess, "TeamViewer", "teamviewerd|TeamViewer|TeamViewer_Service", "Acesso remoto."),
        E(RemoteAccess, "RustDesk", "rustdesk", "Acesso remoto."),
        E(RemoteAccess, "VNC", "x11vnc|vino-server|Xvnc|tvnserver|winvnc", "Acesso remoto."),
        E(Collab, "Microsoft Teams", "teams-for-linux|teams|ms-teams|Teams", "Chamadas usam UDP; sem túnel DTLS a qualidade cai."),
        E(Collab, "Zoom", "zoom|Zoom", "Chamadas usam UDP; avalie bypass do tráfego de mídia."),
        E(Collab, "Slack", "slack|Slack", "Colaboração."),
        E(Collab, "Google Meet/Chat (PWA)", "chrome_app_.*meet.*", "Chamadas no navegador."),
        E(Browsers, "Google Chrome", "chrome|google-chrome|chrome\\.exe", "Usa o repositório de certificados do sistema (Linux: NSS do usuário)."),
        E(Browsers, "Chromium", "chromium|chromium-browser", "Mesmo comportamento do Chrome."),
        E(Browsers, "Microsoft Edge", "msedge|microsoft-edge", "Navegador."),
        E(Browsers, "Firefox", "firefox|firefox-bin|firefox-esr", "Tem repositório de certificados próprio: precisa da política de CA do Netskope."),
        E(Browsers, "Brave", "brave|brave-browser", "Navegador."),
    };

    public static int Order(string category) => Array.IndexOf(new[] { Security, Vpn, Containers, Management, RemoteAccess, Collab, Browsers }, category) is var i && i >= 0 ? i : 99;

    public static void Detect(AnalysisResult r)
    {
        r.Software.Clear();
        var ps = r.Snapshots.Where(s => s.Processes.Count > 0).OrderByDescending(s => s.Processes.Count).FirstOrDefault();
        if (ps is null) return;
        var totalCpu = ps.CpuTimeTotalSec;
        foreach (var g in ps.Processes
                     .Select(p => (P: p, E: Catalog.FirstOrDefault(e => e.Re.IsMatch(p.Name.Trim()))))
                     .Where(x => x.E != null)
                     .GroupBy(x => x.E!.Name))
        {
            var e = g.First().E!;
            var cpu = g.Sum(x => x.P.CpuTimeSec);
            r.Software.Add(new DetectedSoftware(e.Category, e.Name,
                string.Join(", ", g.Select(x => x.P.Name.TrimEnd(':')).Distinct().Take(4)),
                g.Sum(x => x.P.Instances), g.Sum(x => x.P.MemMb),
                totalCpu > 0 && cpu > 0 ? 100 * cpu / totalCpu : null, e.Note));
        }
        var sorted = r.Software.OrderBy(s => Order(s.Category)).ThenByDescending(s => s.CpuSharePct ?? 0).ToList();
        r.Software.Clear(); r.Software.AddRange(sorted);
    }
}
