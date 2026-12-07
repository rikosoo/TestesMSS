---
id: d3-br-eviction-logs
day: 3
type: evidence
source: Splunk + Falcon
title: Tentativas de retorno após a expulsão (05/11 00:00 a 04:00)
tag: branch
branch: true
---
# index=netscaler OR index=network srcip=198.51.100.77 earliest=11/05:00:00 latest=11/05:04:00 + Falcon host=wks-log-0231
2026-11-05T00:12:41.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=HTTPREQUEST session_id=18423 client_ip=198.51.100.77 geo=NL status=401 note="session terminated"
2026-11-05T00:12:44.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=LOGIN_FAILED user=jsilva client_ip=198.51.100.77 geo=NL reason=session_invalid
2026-11-05T00:48:10.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=LOGIN_FAILED user=jsilva client_ip=198.51.100.77 geo=NL reason=account_disabled
2026-11-05T01:22:00.000-03:00 falcon HostStatus ComputerName=WKS-LOG-0231 NetworkContained=true note="host em contenção desde 04/11 23:58"
2026-11-05T01:22:05.000-03:00 falcon NetworkConnectIP4 ComputerName=WKS-LOG-0231 ContextBaseFileName=AnyDesk.exe RemoteAddressIP4=203.0.113.88 RemotePort=443 result=blocked-by-containment
# Observação: o atacante tentou sessões antigas, login com a conta desabilitada e o AnyDesk. Tudo falhou. Sem atividade em AD nem backups.
