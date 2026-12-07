---
id: d5-br-reentry
day: 5
type: memo
source: SOC / NOC
title: [CAMINHO 7 — GPO REMOVIDA, ATACANTE PERMANECE] 07/11
tag: branch
branch: true
---
# [CAMINHO 7 — GPO REMOVIDA, ATACANTE PERMANECE] 07/11

A GPO "Windows Update Policy" foi removida em 06/11. Às 03:00 nada acontece, e a equipe respira.

Às **05:12**, a conta `adm.rcosta` (ainda ativa) autentica no `dc01` a partir do pivô, **recria a GPO** com uma nova tarefa e um novo binário (`upd2.exe`). Às **06:00** a criptografia começa.

Lição: remover o artefato sem cortar o acesso apenas adia o ataque.
