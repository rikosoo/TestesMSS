---
id: d2-news-citrix
day: 2
type: news
source: Portal CiberRadar
title: Citrix Bleed (CVE-2023-4966): sessões do NetScaler roubadas contornam MFA e alimentam ransomware
tag: core
---
# Citrix Bleed (CVE-2023-4966): sessões do NetScaler roubadas contornam MFA e alimentam ransomware

*CiberRadar · 03/11/2026*

Afiliados de ransomware seguem explorando a **CVE-2023-4966 ("Citrix Bleed")**, falha de divulgação de informação (CVSS 9.4) no **NetScaler ADC e NetScaler Gateway** quando configurados como gateway VPN, ICA proxy, RDP proxy ou servidor AAA virtual. Uma requisição malformada ao endpoint de configuração OpenID (`/oauth/idp/.well-known/openid-configuration`), com cabeçalho `Host` anormalmente grande, faz o equipamento devolver memória que contém **tokens de sessão autenticados**.

Com o token em mãos, o atacante reaproveita a sessão (o mesmo `SessionId`) **sem digitar senha e sem passar pelo MFA**. Do ponto de vista dos logs, aparecem requisições de um IP novo, **sem evento de LOGIN**.

**Detalhe importante:** aplicar o patch não encerra as sessões já roubadas. É preciso **matar todas as sessões ativas** do equipamento e tratar as contas como comprometidas.

Segundo a notícia, os alvos preferenciais são empresas com gateways expostos e pouca visibilidade, principalmente logística, saúde e manufatura. Após o acesso inicial, os operadores costumam gastar de 2 a 5 dias em reconhecimento, roubo de credenciais e exfiltração antes de criptografar.

**Indicadores citados:** requisições com `Host` acima de 5.000 caracteres ao endpoint OpenID, respostas HTTP de mais de 100 KB, sessões reutilizadas de IPs de hospedagem.
