---
id: d1-catalogo
day: 1
type: memo
source: Plataforma de logs (Splunk / QRadar / Falcon)
title: Catálogo de fontes de log disponíveis
tag: context
---
# Catálogo de fontes de log

Você pode pedir qualquer fonte abaixo pelo formulário *Solicitar evidência*. Informe **fonte, host/usuário/IP e janela de tempo**. Pedidos amplos demais demoram mais.

## Splunk
- `index=wineventlog`: Security, System e Sysmon de servidores e estações (4624/4625/4648/4672/4688/4698/4769/5136/5145 etc.).
- `index=network`: tráfego do FortiGate (aceito e negado), incluindo bytes enviados e recebidos.
- `index=proxy`: acesso web (Squid): URL, categoria, user-agent.
- `index=netscaler`: syslog do NetScaler Gateway (login, sessão, requisições HTTP).
- `index=linux`: auth.log, syslog e logs de aplicação (Tomcat/Jenkins).
- `index=backup`: logs do Veeam B&R.
- `index=email`: gateway de e-mail.

## QRadar (MSP)
- Lista de *offenses*, regras disparadas e eventos associados.
- Atenção: regras de supressão e fechamento automático do MSP escondem alertas.

## CrowdStrike Falcon
- Detecções (exportação).
- Telemetria de processos, árvore de processos, conexões de rede e escrita de arquivos por host.
- Ações de contenção disponíveis: *Network Contain* de host e IOC blocklist.

## O que perguntar a si mesmo
- Quando começou? Quem é o primeiro host/conta afetado?
- Que contas aparecem em horários ou origens que não combinam com o dono?
- O que sai da rede e para onde?
- O que mexe em backup, AD ou GPO?
- O que é ruído legítimo (scan, patch, backup)?
