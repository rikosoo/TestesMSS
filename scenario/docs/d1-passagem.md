---
id: d1-passagem
day: 1
type: memo
source: SOC / MSP (turno da noite)
title: Passagem de turno: noite de 02/11 para 03/11
tag: context
---
# Passagem de turno: SOC noite → manhã

**Período:** 02/11 18:00 a 03/11 08:00 · **Turno de saída:** MSP N1 · **Turno de entrada:** SOC Atlântica

## Situação geral
Sem incidentes P1 ou P2 abertos no período. Volume normal de eventos.

## Itens abertos
- **1019** Brute force RDP de IPs externos (sev 4). Bloqueado no FortiGate. Monitorar.
- **1022** P2P / BitTorrent em `wks-fin-0112` (sev 3). Aguardando contato com o usuário.

## Fechados no período
- **1020 / 1024** Scanner Nessus (autorizado), fechados por analista.
- **1023** VPN: país atípico, fechada pela regra automática *FP-GeoIP-Tuning-07*. Sem revisão manual.
- **1026** URL de phishing bloqueada, fechada.

## Fila de baixa prioridade (Falcon)
11 detecções Low/Info no período, **nenhuma triada** (SLA de 72 h).

## Mudanças e janelas
Nenhuma mudança aprovada para esta noite.

## Pendências para o próximo turno
- Triagem da fila Low do Falcon.
- Retorno do usuário de `wks-fin-0112` (P2P).
