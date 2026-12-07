---
id: d2-passagem
day: 2
type: memo
source: SOC / MSP (turno da noite)
title: Passagem de turno: noite de 03/11 para 04/11
tag: context
---
# Passagem de turno: SOC noite → manhã

**Período:** 03/11 18:00 a 04/11 08:00 · **Turno de saída:** MSP N1 · **Turno de entrada:** SOC Atlântica

## Situação geral
Incidente de mineração em `jenkins-ci01` em tratamento (escalado para P2). Aguardando janela de patch.

## Itens abertos
- **1021 / 1032** Comunicação com pool de mineração (sev 7), escalada para P2. Patch do Log4j aguarda janela.
- **1027** Ferramenta de acesso remoto (AnyDesk) instalada em estação de Logística, 04/11 01:50 (sev 2). *Fila de baixa prioridade.*
- **1028** Descoberta de AD: múltiplos comandos net/nltest (sev 3). *Sem responsável.*
- **1031** Brute force RDP externo (sev 4). Bloqueado no FortiGate.

## Fechados no período
- **1029** Volume de consultas LDAP: "provável SCCM".
- **1030** PowerShell codificado de `svc_sccm`: SCCM autorizado.
- **1025** VPN de `agomes` (Portugal): confirmado com o gerente.

## Mudanças e janelas
- **Janela do MSP** 04/11 00:30 a 03:00: manutenção de agentes (Falcon e QRadar).

## Service Desk
- **INC-4410** (04/11 07:40): usuária de `wks-log-0231` relata um ícone do AnyDesk que ela não instalou. Encaminhado ao SOC.

## Pendências para o próximo turno
- Triar 1027 e 1028 (sem dono).
- Confirmar com a Logística se há projeto com acesso remoto.
