**Netskope Log Analyzer 5.0.1 — volta à interface e ao diagnóstico da 4.5**

A 5.0.0 foi desfeita: esta versão tem exatamente a interface, as abas e o diagnóstico da 4.5.0 (incluindo a aba Políticas). Uma nova proposta de visual será feita à parte e só publicada depois de aprovada.

---

**Netskope Log Analyzer 4.5.0 — aba Políticas**

Nova aba **Políticas**, logo depois do Resumo, com tudo o que o tenant entregou à máquina/usuário.

- **Private Access — regras recebidas**, lidas do formato real do `npadebuglog` (validado com pacotes reais):
  - **Políticas e aplicações**: nome da política, aplicação, ação (encaminhar ou bloquear), destinos, protocolos/portas, publishers e DNS privado.
  - **Regras destino a destino** por política: hosts, sub-redes e domínios, com as portas de cada um.
  - **Última montagem da política**: horário, versão, usuário e totais de regras de host, domínio e sub-rede declarados pelo cliente.
  - **Última mudança**: regras incluídas e removidas na política, e as regras que existiam em montagens anteriores.
  - **Destinos que o usuário acessou** e qual regra cobre cada um; destinos sem regra aparecem como “cai na regra padrão de bloqueio”.
  - **Redes interceptadas** pelo serviço para o Private Access (nsdebuglog).
- **Steering, exceções e bypass**: domínios e IPs fora do túnel dentro e fora da empresa (On/Off Prem), exceções do fail-close, categorias em bypass, apps com certificado fixo, política de túnel, domínios sobrepostos e detecção on-prem.
- **Client config e steering traduzidos** e **todos os arquivos de configuração** chave a chave (segredos mascarados).
- **Busca** que filtra tudo na aba (política, aplicação, IP, rede, porta, domínio ou chave).
- As políticas de Real-time Protection (web/SaaS) ficam no tenant e são aplicadas na nuvem; elas não vêm no pacote do cliente.
- Relato “Private Access” com site afetado: o Resumo diz qual regra cobre o destino, se ele cai na regra padrão de bloqueio ou se a regra existia só numa política anterior.
- Relatório e `nla-cli` com as mesmas seções.

**Os executáveis não têm assinatura digital.** Libere pelos hashes abaixo — veja [docs/LIBERACAO-TI.md](https://github.com/rcalcic/netskope-log-analyzer/blob/main/docs/LIBERACAO-TI.md).
