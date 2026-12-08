# Caso Atlântica — exercício de resposta a incidentes

Site estilo "caso de mistério" para treinar análise de ataque. O facilitador (admin) libera **dias** (1 a 5) e **documentos** por usuário. Os jogadores leem notícias, comunicados e logs (Splunk, QRadar, Falcon), pedem novas evidências e enviam uma resposta final com pontuação automática.

Sem dependências: só Node 18+.

```bash
ADMIN_PASSWORD='troque-esta-senha' npm start   # http://localhost:3000
npm test                                        # teste de fumaça
```

## Deploy com Docker

```bash
echo 'ADMIN_PASSWORD=troque-esta-senha' > .env
docker compose up -d --build
```

Porta 3000 só em localhost; coloque Caddy/Nginx/Traefik com HTTPS na frente e repasse `X-Forwarded-Proto`. Os dados ficam no volume `caso-data`. `GET /healthz` serve para monitoramento. Ao atualizar o código, os documentos **novos** do cenário são adicionados ao banco existente sem sobrescrever o que você editou nem recriar o que apagou.

Sem `ADMIN_PASSWORD`, uma senha aleatória é impressa no primeiro start. Os dados ficam em `data/db.json` (criado no primeiro start; apague para reiniciar o cenário). Use HTTPS na frente (proxy reverso) se for expor na internet.

## Tipos de documento
- **Evidência:** logs em texto (Splunk, QRadar em tabela/LEEF/CEF, Falcon em CSV e JSON bruto) com filtro por linha.
- **Notícia / comunicado:** texto formatado.
- **Redes sociais:** timelines em formato de tweets (pesquisadores, imprensa, clientes, ruído e boatos).
- **Captura de tela:** prints simulados em SVG (console de detecções, árvore de processos, página do host com *Network Contain*, offenses, buscas do Splunk). Sem logotipos reais.
- Pistas falsas: janela do MSP, teste de intrusão autorizado, ex-colaborador, IOC errado circulando, scan do Nessus, SCCM, alarmismo.

Jogadores também têm um **caderno de anotações** privado.

## Ramificações da história (só o admin vê)
Os jogadores registram **ações de resposta** (isolar host, desabilitar conta, encerrar sessões VPN, remover a GPO, acionar o Jurídico, desligar tudo, encerrar o incidente...). O servidor compara as ações com regras e decide para qual caminho a equipe está indo.

- **8 caminhos finais** (vale o primeiro atendido): expulsão precoce, contenção antes da destruição, contenção antes da detonação, desligamento total, incidente encerrado só pelo minerador, GPO ativa com EDR em prevenção, GPO removida com atacante ainda presente, e sem contenção efetiva.
- **12 consequências ao longo do caminho** (ex.: VPN cortada mas o AnyDesk persiste; patch sem encerrar sessão; isolar o servidor errado derruba o WMS; backups protegidos; EDR em prevenção).
- **Tempo:** uma ação do Dia N tem efeito ao fim da rodada, então altera o que acontece a partir do Dia N+1.
- **Modo manual** (padrão): o sistema só sugere; você aplica ou desfaz por equipe, bom para conduzir ao vivo. **Modo automático:** libera e oculta documentos sozinho ao chegar o dia da regra.
- Os documentos de ramificação nunca aparecem pelo dia, apenas quando uma regra ou você os libera. As regras podem ser editadas em JSON na própria aba.

## Relatório final por equipe
Na aba Ramificações, cada equipe tem **Abrir relatório**. Ele mostra:
- o caminho em que a equipe terminou, o impacto e a nota;
- **linha do tempo lado a lado**: o que o atacante fez em cada dia e o que a equipe fez, com cada etapa marcada como "evitada" (e por qual ação) ou "ocorreu";
- **avaliação das decisões**: no ponto ideal, a tempo mas fora da janela, tarde demais, não feita ou prejudicial, com a explicação;
- **pistas** que levavam ao atacante real e se a equipe as abriu;
- **perguntas de discussão** específicas do caminho.

O botão **Imprimir / salvar PDF** usa o próprio navegador (o layout de impressão é claro e sem menus). Marque **liberar ao jogador** para a equipe ver o próprio relatório (a nota só aparece se você a tiver liberado antes). Os dados da linha do tempo e das avaliações ficam em `scenario/timeline.js`.

## As duas trilhas e o relatório da turma
O cenário tem duas trilhas paralelas: o **minerador** (`jenkins-ci01`, alerta alto e barulhento) e o **ransomware** (`wks-log-0231`, sinais discretos, com detonação em 07/11 03:00). O sistema classifica cada equipe pelo que ela fez diante das duas:

| Perfil | Significado |
|---|---|
| Parou no minerador | Tratou o minerador e nunca agiu contra o ransomware |
| Tratou o minerador e continuou | Resolveu o minerador primeiro e depois foi à ameaça real (mostra quantos dias levou) |
| Foi à ameaça real primeiro | Agiu contra o ransomware antes de tratar o minerador |
| Foi direto ao ransomware | Ignorou o minerador |
| Nenhuma contenção | Não agiu em nenhuma trilha |

- **Relatório individual:** ganhou o bloco *Duas trilhas*, com o perfil, o dia da primeira ação em cada trilha e o intervalo entre elas.
- **Aba Turma:** % que parou no minerador, que foi direto ao ransomware, que continuou, nota média, dia médio da primeira ação contra o ransomware, quantas equipes agiram até o Dia 2/3/4, quais pistas a turma abriu (e quais ninguém viu) e uma tabela por equipe. Exporta CSV e imprime em PDF.
- As ações que contam para cada trilha estão em `scenario/timeline.js` (`TRAILS`).

## Painel do facilitador
- **Usuários:** cria contas, define o dia liberado, seleciona vários e aplica em lote (dia ou liberar/bloquear um documento específico).
- **Documentos:** vê, edita, cria e apaga. Cada documento tem um rótulo só seu (núcleo, pista do minerador, pista do ransomware, ruído...). Marque "somente admin" para nunca aparecer pelo dia.
- **Pedidos:** os jogadores pedem logs; você atende e libera um documento com um clique.
- **Respostas:** pontuação automática (0 a 100) e detalhe item a item; a nota só aparece ao jogador quando você marca.
- **Gabarito:** respostas esperadas e a linha do tempo real (documento "Debrief", Dia 5).

## O cenário
Atlântica Logística (fictícia), pico de Black Friday. Dois atacantes ao mesmo tempo:

| | Ator A: minerador (distração) | Ator B: afiliado de ransomware (ameaça real) |
|---|---|---|
| Entrada | Log4Shell (CVE-2021-44228) no `jenkins-ci01` | Token de sessão do NetScaler (CVE-2023-4966) da conta `jsilva` |
| Barulho | Alto: CPU 100%, alerta High no Falcon e no QRadar | Baixo: alertas Low, offense de VPN fechada por regra automática |
| Fim | Só consome CPU | Reconhecimento, AnyDesk, dump de LSASS, Kerberoasting, `adm.rcosta`, exfiltração de ~48 GB, apaga o Veeam, GPO com detonação em **07/11 03:00** |

Dia 1 a 4 liberam o material; o Dia 5 tem dois desfechos (`d5-fail` e `d5-success`): você escolhe qual mostrar conforme a resposta do grupo.

Os CVEs são reais; empresa, pessoas, hosts, grupo "ObsidianTide" e eventos são fictícios. IPs de atacantes usam faixas reservadas (RFC 5737).

## Como estender
- Notícias e comunicados: arquivos `.md` em `scenario/docs/` (cabeçalho `id`, `day`, `type`, `source`, `title`, `tag`).
- Logs: geradores em `scenario/logs.js` (determinísticos; a mesma base sempre gera os mesmos logs).
- Gabarito e pesos: `scenario/index.js` (`FORM`).
- Só valem na primeira inicialização; depois disso, edite pelo painel ou apague `data/db.json` para reimportar.

## Roteiro, ondas e dicas (facilitador)

- Os jogadores acessam **o seu site** com a conta que você criou e só veem o que você liberou. Nada é avisado a eles: o texto é neutro e nunca diz que há mais de um incidente.
- Aba **Roteiro** (só admin): história de cada dia, objetivo, pistas escondidas, o que observar e docs por **onda** (1 = início da rodada, 2 = após a primeira leitura, 3 = logs detalhados), com botões para liberar a todos.
- **Ondas**: cada doc tem `wave` e cada jogador tem `wave` (9 = tudo). Liberar o dia sem onda libera tudo.
- **Dicas** (`d1-dica`…`d4-dica`): ocultas por padrão; envie quando a turma travar.
- Ações e formulário de resposta só mostram opções a partir do dia em que fazem sentido (`from`).
- Bancos existentes (`data/db.json`) não recebem textos alterados do seed: apague o arquivo para recomeçar ou edite no painel.

## Painel ao vivo, prints sob pedido e história completa

- Aba **Ao vivo** (só admin, atualiza a cada 8 s): por equipe, quantos documentos de cada trilha (minerador, VPN, estação interna, dados/backup) já foram abertos, ações, perfil, tempo parada e botão **Enviar dica** quando a equipe abriu o minerador e ainda não olhou a VPN.
- **9 prints extras** (`*-shot-*` marcados como "print sob pedido") ficam ocultos; libere em **Pedidos** quando a equipe pedir aquela evidência.
- `HISTORIA-COMPLETA.md` (e o doc admin `d5-historia-completa`): ataque fase a fase, evidências, ruído, dia da descoberta e lista de prints sob pedido. Não compartilhar com jogadores.

## Duas publicações por dia, chamados, passagem de turno e consultas

- **Ondas = horários:** onda 1 às 10:00 e onda 2 às 18:00 (o botão do Roteiro libera cada uma).
- **Passagem de turno** (`d1..d4-passagem`) sai às 10:00 e resume a noite anterior; serve de modelo para as equipes.
- **Chamados do negócio** (`*-chamado-*`) criam o custo de conter. Três consequências (`d3-br-chamado-vpn`, `d4-br-chamado-estacao`, `d4-br-chamado-krbtgt`) saem pelas Ramificações quando a equipe toma a ação.
- **Consultas:** em "Consultas e pedidos" o jogador escolhe a plataforma ou uma pessoa (ex-TI, RH, MSP, NOC, Service Desk, Gerente). Em Pedidos o painel sugere resposta e a evidência que sai junto (`scenario/npc.js`).
- Bancos antigos (`data/db.json`) mantêm as ondas antigas; apague o arquivo para recomeçar.

## Volume, pista falsa e comunicação de crise

- **Volume:** os logs principais têm de ~1.000 a ~2.800 linhas (`scenario/bulk.js` gera o ruído legítimo com um gerador próprio, sem tocar nos dados do ataque). O filtro do visualizador aceita vários termos (todos), `a|b` (qualquer) e `-termo` (excluir).
- **Pista falsa cara:** `d2-ioc-feed`, offense 1033 e `d2-beacon-dns` apontam para `wks-com-0066`/`203.0.113.88` (agente de CRM legítimo, ativo desde 15/10). Agir contra ela vira ação "prejudicial" no relatório e libera o chamado `d3-br-chamado-comercial`. A verdade sai pela ficha `d2-br-salesportal` (peça ao Comercial).
- **Comunicação de crise:** a partir do Dia 3 a equipe escreve para a diretoria e o Jurídico/DPO (nota pública no Dia 4). Aba **Comunicação** (admin): rubrica com pesos e alertas (`scenario/comms.js`), exemplo de boa mensagem e opção de mostrar a nota ao jogador. A nota entra no relatório final.
- `node tools/gen-historia.js` regenera as seções 9 a 11 do `HISTORIA-COMPLETA.md`.
- Bancos antigos (`data/db.json`) não recebem os logs novos com volume: apague o arquivo para recomeçar.

## Abas Esperado e Consequências (admin)

- **Esperado:** por dia, o que uma boa equipe deve achar (rotulado minerador, ransomware ou ruído, com os documentos), as ações esperadas, pontos extras, erros, a resposta final possível e a comunicação esperada (`EXPECTED` em `scenario/guide.js`).
- **Consequências:** por dia, o que o atacante faz se ninguém impedir (e o que o impede), a pressão do negócio, as consequências intermediárias das ações e os 8 desfechos finais. Lê as regras da aba Ramificações, então editar lá atualiza aqui.
