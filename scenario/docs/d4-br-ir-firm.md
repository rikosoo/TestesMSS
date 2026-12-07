---
id: d4-br-ir-firm
day: 4
type: memo
source: Consultoria externa
title: Relatório preliminar da consultoria de resposta a incidentes
tag: branch
branch: true
---
# Relatório preliminar da consultoria de resposta a incidentes

Chegamos à Atlântica e validamos de forma independente o que o time interno levantou:

1. Há **dois atores** distintos: o minerador oportunista (`jenkins-ci01`) e um afiliado de ransomware.
2. Pelo comportamento (AnyDesk, rclone renomeado, GPO), o segundo é compatível com o **ObsidianTide**.
3. **IOC adicional:** a GPO prepara um binário chamado `upd.exe` e agenda a execução **de madrugada** (verifiquem a hora da tarefa no `ScheduledTasks.xml`).
4. Recomendação: ações simultâneas, e não em sequência, para o atacante não perceber a primeira medida e acelerar.
