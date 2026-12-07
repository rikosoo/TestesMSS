---
id: d5-br-early
day: 5
type: memo
source: SOC / NOC
title: [CAMINHO 1 — EXPULSÃO PRECOCE] 07/11: dia normal de operação
tag: branch
branch: true
---
# [CAMINHO 1 — EXPULSÃO PRECOCE] 07/11: dia normal de operação

Às 03:00 nada acontece. O afiliado perdeu o acesso em 04/11, antes de roubar credenciais privilegiadas, e **nunca chegou ao AD nem aos backups**.

- Dados exfiltrados: **nenhum**.
- Contas redefinidas: `jsilva` e as contas que ele poderia ter exposto.
- Trabalho restante: patch do NetScaler, auditoria de todas as sessões VPN, endurecimento de política (AnyDesk e EDR em prevenção) e erradicação do minerador.

*Nota do facilitador: a equipe chegou à ameaça real por pistas de baixo ruído, ignorando o alerta mais alto. Esse é o objetivo de aprendizado.*
