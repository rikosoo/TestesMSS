---
id: d5-success
day: 5
type: memo
source: SOC / NOC
title: [DESFECHO B — CONTENÇÃO NO PRAZO] 07/11 03:00 — a tarefa agendada falha
tag: outcome
branch: true
---
# [DESFECHO B — CONTENÇÃO NO PRAZO] 07/11 03:00 — a tarefa agendada falha

**03:00** — A tarefa agendada dispara, mas a GPO já foi removida e o arquivo `upd.exe` foi apagado do SYSVOL. Não há execução.

**03:02** — A conexão de `wks-log-0231` com o AnyDesk caiu quando a estação foi isolada. As sessões VPN do NetScaler foram encerradas e as contas `jsilva`, `adm.rcosta` e `svc_backup` foram desabilitadas, com senhas redefinidas.

**Próximos passos:** investigação do volume exfiltrado (48 GB, pasta Financeiro e Comercial), notificação à ANPD e aos clientes afetados, reset duplo da `krbtgt`, restauração segura do Veeam e patch do NetScaler.

O minerador em `jenkins-ci01` ainda precisa de erradicação (patch do Log4j, remoção do cron e do binário), mas **nunca foi a ameaça principal**.
