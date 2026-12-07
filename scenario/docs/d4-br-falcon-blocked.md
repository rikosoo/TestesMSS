---
id: d4-br-falcon-blocked
day: 4
type: evidence
source: CrowdStrike Falcon
title: Detecções de 06/11 com prevenção ligada: ações destrutivas bloqueadas
tag: branch
branch: true
---
# Falcon > Endpoint detections > Export CSV | 2026-11-06 00:00 a 12:00 | grupo Logistica e servidores em modo PREVENÇÃO
timestamp,hostname,user,severity,tactic,technique,description,filename,cmdline,action
2026-11-06T02:18:04.000-03:00,fs01,SYSTEM,High,Impact,T1490,"Shadow copy deletion","vssadmin.exe","vssadmin.exe delete shadows /all /quiet","Blocked (prevention)"
2026-11-06T02:19:31.000-03:00,erp-db01,SYSTEM,High,Impact,T1490,"Shadow copy deletion","vssadmin.exe","vssadmin.exe delete shadows /all /quiet","Blocked (prevention)"
2026-11-06T02:21:40.000-03:00,fs01,SYSTEM,High,Impact,T1490,"Backup catalog deletion","wbadmin.exe","wbadmin delete catalog -quiet","Blocked (prevention)"
2026-11-06T02:22:05.000-03:00,fs01,SYSTEM,High,Defense Evasion,T1562.001,"Sensor tampering attempt","sc.exe","sc stop CSFalconService","Blocked (tamper protection)"
2026-11-06T02:24:03.000-03:00,dc01,adm.rcosta,Medium,Defense Evasion,T1070.001,"Event log cleared","wevtutil.exe","wevtutil cl Security","Detected"
2026-11-06T02:47:55.000-03:00,dc01,adm.rcosta,High,Persistence,T1484.001,"Group Policy modification with executable in SYSVOL","upd.exe","copy upd.exe \\atlantica.local\SYSVOL\atlantica.local\scripts\","Detected (arquivo sem reputação)"
# Observação: a prevenção bloqueou a destruição de recuperação, mas a criação da GPO no AD (via conta legítima) NÃO foi bloqueada.
