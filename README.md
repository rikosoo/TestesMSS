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
