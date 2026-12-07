---
id: d4-br-rcosta
day: 4
type: memo
source: Service Desk / TI
title: Ricardo Costa confirma: não fiz esses logons
tag: branch
branch: true
---
# Ricardo Costa confirma: não fiz esses logons

Com a conta `adm.rcosta` desabilitada, o Service Desk ligou para Ricardo, que está em **Lisboa**. Ele confirma:

- Não acessou nenhum servidor desde que embarcou, na noite de 04/11.
- O notebook dele ficou em Santos, na `wks-ti-0007`, **desligado**.
- Não conhece o nome de máquina `DESKTOP-9QX2T1L`.

**Conclusão:** os logons de `adm.rcosta` em 05/11 03:20 e depois **não foram dele** (hash reaproveitado, pass-the-hash).
