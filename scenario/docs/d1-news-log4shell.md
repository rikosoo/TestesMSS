---
id: d1-news-log4shell
day: 1
type: news
source: Portal CiberRadar
title: Log4Shell completa cinco anos e ainda alimenta botnets de mineração de Monero
tag: clue-a
---
# Log4Shell completa cinco anos e ainda alimenta botnets de mineração de Monero

*CiberRadar · 02/11/2026*

Pesquisadores de várias empresas de segurança relatam que a vulnerabilidade **CVE-2021-44228 (Log4Shell)**, na biblioteca Apache Log4j 2 (versões 2.0-beta9 a 2.14.1), continua sendo explorada em larga escala. A maior parte dos ataques observados hoje vem de grupos oportunistas, que varrem a internet atrás de servidores Java esquecidos, como Jenkins, Tomcat e ferramentas de monitoramento.

O padrão é quase sempre o mesmo: uma requisição com uma string JNDI no cabeçalho `User-Agent`, `X-Api-Version` ou em um campo de login. Em seguida o servidor baixa um script (`curl ... | bash`) que instala um minerador de criptomoedas, derruba concorrentes e cria persistência via cron.

"Esses grupos não querem seus dados, querem seus ciclos de CPU. O impacto é sentido como lentidão e conta de energia mais alta. Mesmo assim, um servidor comprometido é uma porta aberta para outros", disse um pesquisador.

**Recomendações:** atualizar o Log4j para 2.17.1 ou superior, remover a classe `JndiLookup` quando não for possível atualizar e bloquear saída de rede de servidores de build.
