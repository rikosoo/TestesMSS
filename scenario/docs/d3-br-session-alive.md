---
id: d3-br-session-alive
day: 3
type: evidence
source: Splunk (netscaler)
title: Após o patch do NetScaler: a sessão 18423 continua válida
tag: branch
branch: true
---
# index=netscaler host=ns-gw01 session_id=18423 earliest=11/04:20:00 latest=11/05:03:00
2026-11-04T22:00:12.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=SYSTEM msg="Firmware upgrade finished: 14.1-12.30 (CVE-2023-4966 fixed)" 
2026-11-04T22:03:40.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=SYSTEM msg="Reboot complete. Persistent sessions restored from HA peer: 41"
2026-11-05T01:33:20.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=HTTPREQUEST user=jsilva session_id=18423 client_ip=198.51.100.77 geo=NL method=GET uri=/vpn/api/resources status=200 bytes=5110
2026-11-05T01:33:52.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=TCPCONN user=jsilva session_id=18423 client_ip=198.51.100.77 geo=NL dst=10.20.30.231:3389 note="RDP proxy"
2026-11-05T02:25:10.000-03:00 host=ns-gw01 sourcetype=citrix:netscaler:syslog event=HTTPREQUEST user=jsilva session_id=18423 client_ip=198.51.100.77 geo=NL method=GET uri=/vpn/index.html status=200 bytes=14203
# Observação: as sessões persistidas foram restauradas após o patch, inclusive a roubada.
