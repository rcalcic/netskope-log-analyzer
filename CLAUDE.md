# Netskope Log Analyzer — guia para continuar o desenvolvimento

Este arquivo existe para que qualquer sessão do Claude (pessoal ou corporativa) continue o projeto sem perder contexto.
Responda sempre em **português do Brasil**.

## O que é
App Windows nativo (C#/.NET 8, WPF) que analisa **pacotes de log do Netskope Client salvos pelo usuário** (`NetskopeLogs*.zip`,
nsdiag) e mostra falhas, causa provável e como resolver. Só analisa logs em repouso: não coleta nada, não depende de navegador
(nada de Edge/WebView), roda offline. Público: analista de suporte/TAC que recebe o pacote do usuário.

## Regras do dono do projeto (não negociáveis)
- **Logs são sensíveis.** Nunca commitar, publicar ou subir logs reais (`.gitignore` bloqueia `NetskopeLogs*.zip`, `*.log`, `*.pcap`, `authtoken.pem`).
  Testes e teste de fumaça usam **somente dados sintéticos**. Toda análise é local.
- **Não sugerir nem redigir chamado/ticket para o suporte da Netskope.** A ferramenta e as respostas devem resolver sem depender do suporte.
- Sem dependência de navegador. Links só `https` e só quando o usuário clica.
- Executáveis **sem assinatura digital**: o TI libera por hash (SHA-256). Toda versão publica `SHA256SUMS.txt`; informe os hashes do Setup e do `NetskopeLogAnalyzer.exe` ao entregar.
- Instalador entregue ao dono também em `C:\Users\rcalcic\OneDrive - TDec Redes de Computadores Ltda\Claude\Netskope Log Analyzer` (quando houver acesso à máquina dele).

## Estrutura
```
src/NetskopeLogAnalyzer.Core/   motor de análise (net8.0, sem WPF) — tudo testável no Linux
  Analyzer.cs        leitura do pacote (zip em memória, limites anti zip-bomb), parse de linhas, regras, métricas
  KnowledgeBase.cs   regras (regex → achado) + passos de correção por SO + referências oficiais
  TacInsights.cs     análises de suporte: configuração, steering, DNS, NPA, recursos da máquina, desempenho, resumo do caso
  Focus.cs           sintomas relatados pelo usuário, site/horário, recência (atual × histórico)
  Identity.cs        usuário e máquina (e-mail, login, hostname, série, IDs, interfaces)
  Software.cs        software reconhecido pela lista de processos (EDR, VPNs, Docker, gestão, acesso remoto…)
  NpaPolicy.cs       política do Private Access recebida: blocos multilinha do npadebuglog (Adding Host/Subnet/Domain Rule … SRP version built), montagens, mudanças, destinos acessados, interceptação (nsdebuglog)
  PolicyLists.cs     exceções/bypass/steering On/Off Prem a partir de nsexception, nsbypass(cat), nstunnelpolicy, nsoverlap, nssteering
  ConfigDump.cs      todos os arquivos de configuração do pacote chave a chave (segredos mascarados)
  History.cs         histórico local das análises e comparação com o pacote anterior da mesma máquina
  Report.cs          relatório Markdown (também é a saída do CLI)
  InputLimits.cs     limites de entrada, timeout global de regex, SafeText (saneamento)
  Calibration.cs     janelas de transição (boot, retomada, troca de rede, reinício), canal de controle nunca crítico, falhas esporádicas → informativo
src/NetskopeLogAnalyzer/        app WPF: MainWindow.Sections.cs (as 8 seções + Table() ordenável), V3 (gráficos, incidente, atualização), V4 (relato), V41 (identificação), V42 (configurações), V5 (máquina), Policies (regras NPA e arquivos de config); Theme.cs; Services/
tools/NetskopeLogAnalyzer.Cli/  nla-cli: roda o motor no Linux e imprime o relatório (usado para validar com pacotes reais)
tests/NetskopeLogAnalyzer.Tests xUnit, dados sintéticos
installer/                      Inno Setup
build.ps1                       testes + publish single-file + Setup + portátil + SHA256SUMS
```

## Como compilar e publicar
- Não precisa de .NET local: **o GitHub Actions compila tudo**.
  - `release.yml` (Windows): roda `build.ps1`; **publica uma release quando o arquivo `VERSION` muda** (ou por `workflow_dispatch`).
  - `cli.yml` (Linux): testes + publica o `nla-cli` (linux-x64) na release rascunho “nla-cli (validação)”.
  - `smoke.yml` (Windows, manual): abre o app com pacotes sintéticos, percorre todas as abas nos temas claro e escuro e sobe os prints para a release rascunho “Resultados do teste de fumaça”.
  - Nenhum secret é necessário: só `GITHUB_TOKEN` com `contents: write`.
- Para lançar versão: atualizar `RELEASE_NOTES.md` (vira o corpo da release e as “Novidades” dentro do app), `docs/LIBERACAO-TI.md` (nome do Setup) e `VERSION`; push; conferir a release e o `SHA256SUMS.txt`.
- Mensagens de commit em português, descritivas.
- Baixar assets de release: `gh api -H "Accept: application/octet-stream" repos/<owner>/<repo>/releases/assets/<id> > arquivo`.

## Como validar uma mudança no motor
1. Teste sintético em `tests/` (um arquivo `V<versão>Tests.cs` por rodada).
2. Push → baixar o `nla-cli` da release “nla-cli (validação)”.
3. Rodar em pacotes reais **fora do repositório**: `nla-cli pacote.zip [--sintomas a,b] [--site x] [--horario "dd/MM/aaaa HH:mm"] [--historico hist.json]`.
   O CLI lista também lacunas e mensagens não classificadas — use para achar padrões novos.
4. UI: disparar `smoke.yml` e olhar os prints (principalmente tema escuro: textos e tabelas precisam de `{DynamicResource Ink}`).

## Decisões já tomadas
- Coletor/telemetria contínua foi **removido** (3.2.x). Não há CPU/Wi-Fi em tempo real; a aba Dispositivo mostra só a foto do pacote (ps/tasklist) e sinais de carga nos logs.
- **Recência**: o que só ocorreu mais de 24 h (configurável) antes da coleta ou do horário informado vira “histórico” e não entra no resultado.
- Vários pacotes da mesma máquina abertos juntos: arquivos e linhas idênticos contam uma vez.
- 403 do canal de notificações (longpoll da UI) é ruído; erros HTTP mostram qual requisição falhou.
- Tenant vem do `nsconfig.json` (`gateway-<tenant>.goskope.com`); nomes tipo `sao1` são POP.
- Tema escuro com a paleta Netskope (Theme.cs). 5.0: menu lateral (TabControl `NavTabs`, TabStripPlacement Left) com 8 seções: Diagnóstico, Linha do tempo, Private Access, Rede e túnel, Máquina e usuário, Configuração, Pacote, Explorador de logs. Tabelas são DataGrid (Table() em MainWindow.Sections.cs): ordenáveis por valor, copiáveis.
- **Removidos na 5.0** (não confiáveis a partir dos logs): Experience Score, disponibilidade %, baseline/aba Aplicações, importação de telemetria JSONL, linha do tempo em canvas, porcentagem de confiança (agora alta/média/baixa).
- **Calibração (5.0)**: falhas logo após boot/retomada/troca de rede/reinício do serviço → informativo (Finding.TransitionCount); canal de controle (timeout, dns, cfgdl, restapi, gslb…) no máximo Atenção e informativo quando < 1/h ativa sem rajada (10 em 10 min) em pacotes com 6 h+; desabilitar pelo usuário não é incidente crítico; npagw vira informativo quando existe npadrops.
- Atualização automática: só hosts do GitHub, nome do Setup validado, SHA-256 conferido antes de executar. A URL do feed tem padrão no código e pode ser trocada pela política `UpdateFeedUrl` (registro).

## Formato real da política do Private Access (npadebuglog, cliente 142)
Cada regra é um bloco: linha com horário terminando em `Adding Host|Subnet|Domain Rule`, seguida de linhas SEM horário:
`Policy Name: …`, `App Name: [..]`, `destino:tcp:53; tcp:443; udp:53; (#proto:N)` (o log lista no máximo 20 portas; N é o total),
`Action:forward|drop`, `Publishers:id id…`, `Use Private DNS: true`, `Trust Self Signed Certs: true`. A montagem fecha com
`SRP version 3 built in X ms, N bytes, tenant [], user [e-mail], #HostRules H #DomainRules D #SubnetRules S.` A regra `default-service` (`*`, drop) é o bloqueio padrão.
Consultas: `getTunnelRule(): Getting policy rule for host H ip hex(IP), proto 6 port P`. O nsconfig/nssteering NÃO trazem a lista de apps privadas.

## Ambiente de clientes conhecido (pacotes reais analisados)
Clientes Linux (Ubuntu 24.04) com CrowdStrike, FortiClient (em migração para Netskope ZTNA), SSSD/AD, GLPI, Docker em parte das máquinas.
Problemas recorrentes: timeouts com o tenant, falhas de DNS corporativo, quedas de keepalive do NPA, CA do Netskope fora do repositório do Linux,
fila do filtro cheia, FortiClient residual. Investigações anteriores: ML-KEM/Frame (não aparece nos logs do cliente), correção de SSL no Linux, monitor de 18/11.

## Se o repositório mudar de dono (ex.: org corporativa no GitHub)
Atualize a URL em: `src/NetskopeLogAnalyzer/Services/AppSettings.cs` (UpdateFeedUrl), `src/NetskopeLogAnalyzer/Services/UpdateService.cs`
(página de releases padrão), `installer/NetskopeLogAnalyzer.iss` (AppPublisherURL), `docs/LIBERACAO-TI.md` e `RELEASE_NOTES.md`.
Sem isso, as cópias instaladas continuam buscando atualização no repositório antigo.
