---
id: d3-br-ip-blocked
day: 3
type: evidence
source: Splunk (network)
title: Bloqueio de 198.51.100.77: negações e mudança de canal
tag: branch
branch: true
---
# index=network srcip=198.51.100.77 earliest=11/04:20:00 latest=11/05:04:00
date=2026-11-04 time=21:05:12 devname=fw-edge01 srcip=198.51.100.77 dstip=203.0.113.10 dstport=443 proto=6 action=deny policy="Block-IOC-Manual"
date=2026-11-04 time=21:05:40 devname=fw-edge01 srcip=198.51.100.77 dstip=203.0.113.10 dstport=443 proto=6 action=deny policy="Block-IOC-Manual"
date=2026-11-04 time=23:50:02 devname=fw-edge01 srcip=198.51.100.77 dstip=203.0.113.11 dstport=3389 proto=6 action=deny policy="Block-IOC-Manual"
# Falcon NetworkConnect (wks-log-0231):
2026-11-05T01:22:05.000-03:00 falcon NetworkConnectIP4 ComputerName=WKS-LOG-0231 ContextBaseFileName=AnyDesk.exe RemoteAddressIP4=203.0.113.88 RemotePort=443 (relay)
2026-11-05T01:22:09.000-03:00 falcon UserLogon ComputerName=WKS-LOG-0231 UserName=jsilva LogonType_decimal=10 note="sessão via AnyDesk (loopback)"
# Observação: o IP bloqueado deixou de aparecer, mas a atividade interna continuou via AnyDesk (relay em 203.0.113.88).
