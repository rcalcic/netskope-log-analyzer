**Netskope Log Analyzer 5.0.0 — interface nova e diagnóstico calibrado**

Interface reorganizada e diagnóstico revisto com pacotes reais: menos alarme falso, menos texto e só o que os logs permitem afirmar.

**Interface**
- **Menu lateral com 8 seções** no lugar das 12 abas: Diagnóstico, Linha do tempo, Private Access, Rede e túnel, Máquina e usuário, Configuração, Pacote e Explorador de logs. O menu mostra o pacote, o usuário, a máquina e o período dos logs, com contadores de problemas e incidentes.
- **Diagnóstico numa tela só**: veredito, usuário/máquina/versão/tenant em destaque, relato do usuário, **problemas atuais agrupados por tema** (Túnel, Private Access, Conectividade, DNS…), com informativos, histórico e ruído conhecido recolhidos. Ao lado: estado dos túneis no fim dos logs, comparação com o pacote anterior e resumo do caso.
- **Tabelas ordenáveis e copiáveis**: clique no cabeçalho para ordenar (datas, durações e números pelo valor), selecione linhas e copie com Ctrl+C ou pelo botão direito (com cabeçalho). Listas longas têm busca.
- **Linha do tempo em tabela** (com busca), no lugar da faixa horizontal que ficava fora de ordem e ilegível com muitos eventos. Incidentes recolhíveis, do mais recente para o mais antigo.
- Confiança da causa provável como **alta, média ou baixa** (sem porcentagens inventadas).
- Políticas do Private Access ficam na seção Private Access; exceções e bypass, em Rede e túnel; todas as chaves dos arquivos, em Configuração.
- Tema escuro: textos do menu e das tabelas legíveis.

**Diagnóstico mais preciso** (validado em 27 pacotes reais)
- Falhas logo depois de ligar, voltar da suspensão, trocar de rede ou reiniciar o serviço não contam mais como problema; o cartão mostra quantas ocorrências foram nessas transições.
- Falhas do canal de controle (baixar configuração, API do tenant, DNS, GSLB) nunca são críticas; quando esporádicas ao longo de dias de log, viram informativo.
- Períodos com a máquina suspensa ou desligada não contam como túnel fora do ar.
- Incidentes curtos em transições e rajadas de poucos segundos não viram incidente; rajadas próximas do mesmo tipo são agrupadas. Desabilitar pelo usuário não é mais incidente crítico.
- As quedas do gateway do Private Access ficam resumidas num item só, com motivo e tempo até voltar.
- Correção: campo vazio do `systeminfo` não pega mais o valor da linha seguinte; o sistema operacional aparece no cabeçalho.

**Removido** (não dá para calcular de forma confiável a partir dos logs do cliente)
- *Experience Score* e porcentagem de disponibilidade do túnel (contavam períodos com a máquina desligada).
- Aba Aplicações com tabela de *baseline* vazia; importação de telemetria contínua (resto do coletor removido na 3.2).

**Os executáveis não têm assinatura digital.** Libere pelos hashes abaixo — veja [docs/LIBERACAO-TI.md](https://github.com/rcalcic/netskope-log-analyzer/blob/main/docs/LIBERACAO-TI.md).
