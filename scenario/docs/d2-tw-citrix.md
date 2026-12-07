---
id: d2-tw-citrix
day: 2
type: social
source: Rede social (simulada)
title: Timeline: pesquisadores discutem a CVE-2023-4966 (Citrix Bleed) e IOCs
tag: clue-b
---
@cti_lucasprado | Lucas Prado · Analista de CTI | 03/11 07:50 | 903 | 611
🔴 Afiliados seguem explorando **CVE-2023-4966 (Citrix Bleed)** na América Latina. Padrão que vemos: 1) requests ao /oauth/idp/.well-known/openid-configuration com Host gigante, 2) sessão reutilizada de IP de hospedagem **sem LOGIN**, 3) RDP interno poucas horas depois. IOCs no próximo tweet ⬇️

@cti_lucasprado | Lucas Prado · Analista de CTI | 03/11 07:53 | 744 | 502
IOCs parciais (últimos 10 dias): 198.51.100.81, 192.0.2.250. Outros IPs da mesma faixa 198.51.100.0/24 também aparecem como origem. (Revisem seus logs de NetScaler, e não só os de alerta!)

@sec_marina | Marina Teixeira · Blue Team | 03/11 08:30 | 311 | 90
Atualização: o IP **192.0.2.250** que aparece em listas de IOC circulando por aí é de um **scanner de pesquisa acadêmica**, não é malicioso. Cuidado com falso positivo ao bloquear tudo.

@hype_sec_br | Hype Sec BR | 03/11 09:12 | 47 | 15
TODAS as VPN do Brasil estão comprometidas!!! Desliguem tudo agora!!! Compartilhem 🚨🚨🚨

@netscaler_suporte_br | Suporte NetScaler (revenda) | 03/11 10:00 | 55 | 20
Para clientes: atualizem para as versões corrigidas e executem o encerramento de todas as sessões ativas após o patch. Documentação oficial no portal do fabricante.

@tlima_log | Tiago Lima | 03/11 13:15 | 3 | 0
Minha VPN caiu duas vezes hoje de manhã, alguém mais?
