---
id: d5-br-mid
day: 5
type: memo
source: SOC / NOC
title: [CAMINHO 2 — CONTENÇÃO ANTES DA DESTRUIÇÃO] 07/11
tag: branch
branch: true
---
# [CAMINHO 2 — CONTENÇÃO ANTES DA DESTRUIÇÃO] 07/11

O afiliado foi expulso na rodada 3. **Backups, shadow copies e GPO estão intactos** e nada foi criptografado.

Mas ele já tinha:
- **Credenciais** de `jsilva`, `adm.rcosta` e das contas de serviço (inclusive uma cópia do NTDS.dit).
- Aproximadamente **31 GB** de arquivos do Financeiro e Comercial.

Próximos passos: reset duplo da `krbtgt`, rotação de todas as senhas privilegiadas, notificação à ANPD e monitoramento de vazamento.
