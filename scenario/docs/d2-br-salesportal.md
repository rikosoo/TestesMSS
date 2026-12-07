---
id: d2-br-salesportal
day: 2
type: memo
source: Comercial / CAB
title: Ficha de homologação: agente SalesPortal Sync (CAB-2291)
tag: branch
branch: true
---
# Ficha de homologação: SalesPortal Sync

**Mudança:** CAB-2291 · **Aprovada em:** 14/10/2026 · **Responsável:** Beatriz Lemos (Diretora Comercial)

O **SalesPortal** é o CRM novo do Comercial, contratado em outubro. O agente **SalesPortalSync.exe** (assinado pelo fornecedor) foi distribuído pelo SCCM em **18 estações do Comercial**, entre 15/10 e 16/10, e sincroniza a cada ~60 segundos com `crm-sync.salesportal.example` (203.0.113.88).

**Observação do fornecedor:** o IP 203.0.113.88 pertenceu a outro cliente em 2023 (campanha "SilverCRM", infraestrutura comprometida e já desativada) e foi reatribuído ao SalesPortal em 2024. A inteligência de ameaças ainda o lista por inércia.

**Efeito de bloquear:** o agente deixa de sincronizar e a equipe comercial perde o CRM (pedidos, cotações e ligações de clientes).
