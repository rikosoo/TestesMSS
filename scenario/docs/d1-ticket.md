---
id: d1-ticket
day: 1
type: memo
source: Service Desk / NOC
title: INC0048213 — Alta CPU em jenkins-ci01
tag: clue-a
---
# INC0048213 — Alta CPU em jenkins-ci01

**Aberto em:** 03/11/2026 13:52 · **Prioridade:** P2 · **Solicitante:** NOC

O monitoramento de infraestrutura mostra CPU entre 95% e 100% em `jenkins-ci01` desde pelo menos o dia 29/10. As builds do fornecedor do WMS passaram a demorar três vezes mais. O Falcon gerou detecção de severidade alta às 13:58.

**Nota do analista L1 (NortelTI):** o QRadar tem ainda uma offense de VPN com *geo anomaly* para um usuário de Logística. Foi **fechada automaticamente** pela regra de ajuste de falsos positivos de geolocalização (a base de GeoIP erra com operadoras móveis). Nenhuma ação.

**Nota do NOC:** o servidor é antigo (Java 8 e Tomcat 9). Não há janela de patch agendada, porque o fornecedor do WMS pede aprovação.
