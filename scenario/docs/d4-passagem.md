---
id: d4-passagem
day: 4
type: memo
source: SOC / MSP (turno da noite)
title: Passagem de turno: noite de 05/11 para 06/11
tag: context
---
# Passagem de turno: SOC noite → manhã

**Período:** 05/11 18:00 a 06/11 08:00 · **Turno de saída:** MSP N1 · **Turno de entrada:** SOC Atlântica

## Situação geral
Madrugada com **alto volume de alertas críticos**. O N1 escalou ao N2 às 02:30 e ao N3 às 06:10, sem retorno até o fim do turno.

## Itens abertos (todos sem responsável atribuído)
- **1041** Grande volume de dados enviados para a internet (sev 8), 94 eventos. *Aguardando análise.*
- **1051** Alteração de GPO fora da janela de mudança por conta privilegiada (sev 7).
- **1052** Exclusão de shadow copies em múltiplos servidores (sev 8).
- **1053** Tentativa de adulteração do sensor EDR bloqueada (sev 6).
- **1054** Log de segurança do `dc01` limpo (sev 7).
- **1043 / 1044 / 1046** da noite anterior, ainda abertas.

## Fechados no período
- **1042** Dados enviados para destino conhecido (Backup-Cloud).

## Backup
O Veeam B&R **não está integrado ao QRadar** (apenas ao Splunk). O turno não verificou o Veeam. O NOC reporta falha de jobs às 01:03 (sem detalhe).

## Mudanças e janelas
Nenhuma mudança aprovada na madrugada.

## Pendências para o próximo turno
- Abrir crise (P1) e definir líder de incidente.
- Verificar Veeam e a GPO alterada.
