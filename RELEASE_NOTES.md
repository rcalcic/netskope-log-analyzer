**Netskope Log Analyzer 4.3.0 — aba Dispositivo repaginada**

A aba **Dispositivo** agora mostra só o que o pacote revela de fato sobre a máquina. Saíram os gráficos, o baseline e as anomalias de CPU, memória, disco e Wi-Fi: o pacote de logs não mede isso de forma contínua.

- **Pontos de atenção na máquina**: só o que foi identificado nos logs ou na foto do pacote — consumo alto de CPU ou memória, processo dominante, disco cheio, máquina sem reiniciar há muito tempo, serviço do Netskope atrasado por máquina sobrecarregada, fila de pacotes cheia, VPN concorrente, interfaces órfãs, redes sobrepostas e CA fora do repositório do sistema. Cada item leva direto ao “como resolver” no Diagnóstico. Sem nada disso, a aba diz que a máquina está normal.
- **Máquina** e **Netskope Client nesta máquina**: hostname, fabricante, modelo, série, sistema, disco criptografado, tenant, versão, data de instalação, IDs e configuração.
- **Recursos na hora da coleta**: tempo ligado, núcleos, CPU média desde o boot, quem mais usou CPU, memória e discos, com referência e situação.
- **Processos que mais pesam**: fatia de todo o tempo de CPU desde o boot e memória de cada processo.
- **Software que convive com o Netskope**, reconhecido pela lista de processos: EDR/antivírus (CrowdStrike, Defender, SentinelOne, Sophos…), outras VPNs/ZTNA (FortiClient, AnyConnect, GlobalProtect, Zscaler, WARP, WireGuard, Tailscale…), contêineres e VMs (Docker, Podman, VirtualBox, VMware, KVM), gestão de TI e domínio (SSSD, GLPI, FusionInventory, Intune, Landscape), acesso remoto (xrdp, AnyDesk, TeamViewer, VNC), chamadas (Teams, Zoom, Slack) e navegadores — com memória, fatia de CPU desde o boot e o que considerar em cada um.
- O relatório ganhou a seção “Software relevante na máquina”.

**Os executáveis não têm assinatura digital.** Libere pelos hashes abaixo — veja [docs/LIBERACAO-TI.md](https://github.com/rcalcic/netskope-log-analyzer/blob/main/docs/LIBERACAO-TI.md).
