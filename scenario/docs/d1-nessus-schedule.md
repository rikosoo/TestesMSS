---
id: d1-nessus-schedule
day: 1
type: memo
source: Gestão de Vulnerabilidades
title: Calendário de varreduras do Nessus (novembro)
tag: noise
---
# Calendário de varreduras do Nessus

Varreduras **autenticadas e não autenticadas** a partir de `nessus01` (10.20.9.5), contas `svc_nessus`.

- Segundas e quintas, 01:00 às 05:00: servidores (10.20.1.0/24 a 10.20.5.0/24).
- Terças, 22:00 às 04:00: estações (10.20.30.0/24).
- O plugin de Log4Shell inclui testes com strings JNDI e callback DNS; **ele gera alertas "ruidosos" por design**.

Alertas de port scan e de 4625/4624 com origem em 10.20.9.5 nesse horário são esperados.
