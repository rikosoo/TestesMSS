---
id: d2-ioc-feed
day: 2
type: memo
source: MSP / Feed de inteligência de ameaças
title: Feed de IOCs recomendados para bloqueio (atualização 04/11 06:00)
tag: noise
---
# Feed de IOCs: atualização de 04/11, 06:00

Indicadores publicados pelo fornecedor de inteligência e distribuídos pelo MSP. **Recomendação do fornecedor: bloquear todos os indicadores de confiança média ou alta.**

| Tipo | Indicador | Campanha | Primeira vez | Confiança |
|---|---|---|---|---|
| IP | 203.0.113.88 | SilverCRM (infraestrutura de C2) | 06/2023 | Média |
| Domínio | crm-sync.salesportal.example | SilverCRM | 06/2023 | Média |
| IP | 198.51.100.140 | Qakbot (distribuição) | 03/2023 | Baixa |
| IP | 192.0.2.250 | Varredura em massa | 09/2022 | Baixa |
| Hash (SHA256) | 9f2c…e41a | Loader "SilverCRM" | 06/2023 | Média |

**Observação do MSP:** o indicador 203.0.113.88 foi correlacionado com a offense **1033** (beaconing periódico de uma estação interna). Aguardando análise.
