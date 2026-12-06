---
id: d2-diretorio
day: 2
type: memo
source: RH / TI
title: Diretório de contas relevantes e rotinas normais
tag: context
---
# Diretório de contas relevantes e rotinas normais

| Conta | Quem é | Rotina normal |
|---|---|---|
| jsilva | João Silva, analista de Logística (Santos) | Estação `wks-log-0188`. Trabalha 08:00 às 18:00, às vezes de casa por VPN. **Nunca acessa estações de outros colegas.** Em 03/11 está de folga. |
| adm.rcosta | Ricardo Costa, administrador de domínio (TI) | Só usa `wks-ti-0007`. Embarcou na noite de 04/11 para uma agenda externa e fica **sem acesso à rede até 07/11** (voo para Lisboa e agenda externa). |
| svc_backup | Conta de serviço do Veeam | Só autentica a partir de `veeam01`. |
| svc_sccm | Conta de serviço do SCCM | Executa scripts PowerShell nas estações às terças. |
| svc_nessus | Scanner de vulnerabilidades | A partir de `nessus01` (10.20.9.5). |
| mfernandes | Gerente do Financeiro | `wks-fin-0112`, acessa o fs01. |

**Convenção de nomes de máquinas:** `wks-<área>-<4 dígitos>`. Máquinas externas aparecem com nomes como `DESKTOP-XXXXXXX` ou `WIN-XXXXXXXXXXX`.
