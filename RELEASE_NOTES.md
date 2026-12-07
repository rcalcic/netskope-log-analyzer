**Netskope Log Analyzer 4.4.0 — regras do Private Access e configuração completa**

A aba **Configuração** agora lista tudo o que o tenant entregou ao cliente, e não só os itens traduzidos.

- **Private Access — política recebida**: as regras e aplicações privadas que o cliente recebeu na política do NPA (SRP), lidas do `npadebuglog` e dos arquivos de configuração.
  - **Regras**: nome, destino, protocolos/portas, ação (permitir, bloquear, remediar) e quando apareceu pela última vez.
  - **Aplicações privadas**: host, IP, rede ou curinga, com os protocolos e portas liberados.
  - **Atual × antiga**: o que não veio na atualização mais recente da política (removido ou alterado no tenant) aparece como “antiga”.
  - **Atualizações da política**: quantas vezes o cliente buscou a política e com que status; aviso quando a última busca falhou.
  - **Destinos consultados**: cada host/porta que o cliente procurou na política e qual aplicação cobre; destinos sem aplicação ficam marcados.
  - **Nomes resolvidos pelo túnel** e **linhas de política em formato ainda não interpretado** (nada fica de fora).
- **Todos os arquivos de configuração**: cada chave de cada arquivo do pacote (nsconfig, nssteering, nsexception, nsbypass, nsuser.conf…), com a finalidade do arquivo. Tokens, chaves e certificados aparecem mascarados.
- **Busca** na aba Configuração: filtra regras, aplicações, destinos e chaves (ex.: `intranet`, `3389`, `failClose`).
- **Relato “Private Access” com site afetado**: o Resumo diz se o destino está coberto por alguma aplicação privada recebida, se há regra de bloqueio para ele ou se ele saiu da política.
- O relatório ganhou as seções “Política do Private Access recebida” e “Anexo: configuração completa do pacote”.

**Os executáveis não têm assinatura digital.** Libere pelos hashes abaixo — veja [docs/LIBERACAO-TI.md](https://github.com/rcalcic/netskope-log-analyzer/blob/main/docs/LIBERACAO-TI.md).
