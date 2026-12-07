---
id: d3-passagem
day: 3
type: memo
source: SOC / MSP (turno da noite)
title: Passagem de turno: noite de 04/11 para 05/11
tag: context
---
# Passagem de turno: SOC noite → manhã

**Período:** 04/11 18:00 a 05/11 08:00 · **Turno de saída:** MSP N1 · **Turno de entrada:** SOC Atlântica

## Situação geral
Três offenses de severidade média/alta abertas durante a madrugada, **sem dono**. Escaladas ao N2 do MSP às 07:50, retorno previsto para as 12:00.

## Itens abertos
- **1043** Rajada de tickets Kerberos RC4 (sev 5).
- **1044** Logon de admin de domínio a partir de estação incomum (sev 6).
- **1046** Dump de credenciais (LSASS) detectado pelo EDR (sev 7).
- **1027 / 1028** (da noite anterior) seguem sem dono.
- **1021 / 1032** Minerador: patch do Log4j ainda sem janela aprovada.

## Fechados no período
- **1045** Port scan do Nessus (whitelist do scanner).

## Mudanças e janelas
- Scan do Nessus 05/11 01:00 (programado).
- RH informa: **adm.rcosta** embarcou ontem à noite; sem acesso à rede até 07/11.

## Pendências para o próximo turno
- Atribuir dono às offenses 1043, 1044 e 1046.
- Confirmar com a TI quem usou privilégios de admin de domínio na madrugada.
