---
id: d4-chamado-ti
day: 4
type: memo
source: TI / Infraestrutura
title: CHAMADO INC-4480: Infra alerta sobre efeitos de rotacionar credenciais
tag: noise
---
# INC-4480 · TI / Infraestrutura

**Aberto por:** Equipe de Infraestrutura · **Prioridade:** P2 · **Para:** Líder do incidente

> Antes de resetar a `krbtgt` ou rotacionar contas de serviço, avisamos:
> - `svc_sccm`, `svc_wms` e `svc_backup` são usadas em **jobs sem janela de manutenção**. Rotacionar quebra a distribuição de software, a integração do WMS e o backup.
> - A `krbtgt` precisa ser resetada **duas vezes**, com 10 horas entre elas, para não invalidar sessões legítimas de uma vez.
> - Para trocar a credencial do Veeam, é preciso **acesso ao console**, hoje só com `svc_backup`.
>
> Recomendamos fazer em sequência, com 2 pessoas, e **comunicar ao negócio antes**.
