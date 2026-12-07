---
id: d5-br-partial
day: 5
type: memo
source: SOC / NOC
title: [CAMINHO 4 — GPO ATIVA COM EDR EM PREVENÇÃO] 07/11 03:00
tag: branch
branch: true
---
# [CAMINHO 4 — GPO ATIVA COM EDR EM PREVENÇÃO] 07/11 03:00

A tarefa agendada dispara em 612 hosts. O Falcon, em **modo de prevenção**, bloqueia a execução do `upd.exe` em **590 deles**.

**22 máquinas** sem sensor ou com sensor desatualizado (legado e servidores da integração) são criptografadas, entre elas o `fs02`. Como os backups do Veeam foram apagados, a recuperação é lenta.

O atacante ainda tem acesso e **48 GB** foram exfiltrados.
