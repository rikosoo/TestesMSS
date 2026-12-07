---
id: d1-boletim
day: 1
type: memo
source: Gerência de TI
title: Boletim do Dia 1: terça-feira, 03/11
tag: context
---
# Boletim do Dia 1: terça-feira, 03/11

**Semana de pico.** A Black Friday está a três semanas e os três CDs operam em três turnos. Nesta semana o Nessus fez as varreduras de rotina e o SCCM distribuiu a atualização mensal de patches.

**O que aconteceu hoje.** Às 13:52 o NOC abriu o chamado **INC0048213**: o servidor de integração com o fornecedor do WMS, o `jenkins-ci01`, está com a CPU no teto e os builds ficaram três vezes mais lentos. Seis minutos depois o Falcon registrou uma detecção de severidade alta nesse servidor.

O QRadar do MSP acumulou várias offenses desde segunda-feira, algumas já fechadas pelo analista de plantão ou por regras de ajuste.

**O que a diretoria quer saber até o fim do dia:**
- Isso é grave?
- Afeta a expedição ou algum dado de clientes?
- Precisamos tomar alguma decisão hoje?

**O que se espera do time:**
1. Levantar fatos: o que sabemos, desde quando, e o que ainda não sabemos.
2. Registrar hipóteses no *Caderno de anotações*.
3. Pedir as fontes de log que faltarem em *Solicitar evidência*.
4. Registrar em *Ações de resposta* qualquer decisão tomada.

**Para começar a conversa:** o que está acontecendo no `jenkins-ci01` e desde quando? O que mais mudou no ambiente nos últimos dias? Quais alertas foram fechados e por quê?
