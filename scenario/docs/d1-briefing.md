---
id: d1-briefing
day: 1
type: memo
source: Diretoria de TI
title: Dossiê do caso — Atlântica Logística S.A.
tag: context
---
# Atlântica Logística S.A.

*Aviso: empresa, pessoas, hosts e eventos são fictícios. IPs de atacantes usam faixas reservadas (RFC 5737). Os CVEs citados são reais.*

## Quem somos
Fundada em 1987 em Santos (SP). 1.850 colaboradores, 3 centros de distribuição (Santos/SP, Itajaí/SC e Suape/PE) e frota de 420 caminhões. Atendemos varejo, farma (cadeia fria) e automotivo. Receita de 2025: R$ 2,3 bi. Entre novembro e dezembro operamos no pico (Black Friday e Natal): **um dia parado custa cerca de R$ 6,5 mi**.

## Arquitetura (resumo)
- Active Directory `atlantica.local`: dc01 (10.20.1.10) e dc02 (10.20.1.11).
- Acesso remoto: NetScaler Gateway `ns-gw01` (203.0.113.10), VPN SSL com login AD + MFA por aplicativo. Pool de VPN 10.99.0.0/24.
- WMS "Armazena" e ERP (SQL Server em `erp-db01`, 10.20.3.30).
- Servidores de arquivos `fs01` (10.20.2.20, Financeiro/Comercial) e `fs02`.
- Backup: Veeam B&R 12 em `veeam01` (10.20.4.40), repositório em disco local e cópia noturna em nuvem.
- Estações de trabalho: `wks-log-XXXX` (Logística), `wks-fin-XXXX` (Financeiro), `wks-ti-XXXX` (TI).
- `jenkins-ci01` (10.20.5.14): servidor legado de integração com o fornecedor do WMS, publicado na internet na porta 8443.
- Segurança: CrowdStrike Falcon em estações e servidores, Splunk (Windows, firewall, proxy, NetScaler), QRadar do MSP NortelTI (SOC L1 24x7), FortiGate de borda, Nessus semanal, SCCM para patches.

## Como funciona o exercício
Você faz parte do time de resposta a incidentes. A cada dia chegam novos materiais: logs, alertas, notícias e comunicados internos. **Nem tudo é relevante.** Há mais de uma atividade maliciosa no ambiente.

Objetivo: descobrir quem é o atacante mais perigoso, como ele entrou, o que já fez e qual será o próximo passo, e **cortar o acesso dele antes que seja tarde**.

Use *Solicitar evidência* para pedir fontes de log (veja o Catálogo de fontes). Quando tiver conclusões, envie a *Resposta final*. Todos os horários estão em BRT (UTC-3).

**Decisões têm consequência.** Na tela *Ações de resposta* você registra o que o time decide fazer (isolar um host, desabilitar uma conta, encerrar sessões, remover uma GPO, entre outras). Cada ação vale para o dia em que você está e muda o que acontece **a partir do dia seguinte**. Ações exageradas ou erradas também têm custo.
