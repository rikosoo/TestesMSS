---
id: d4-br-veeam-protected
day: 4
type: evidence
source: Splunk (backup)
title: Veeam B&R (06/11, 01:20 a 02:30): tentativa de exclusão falha
tag: branch
branch: true
---
# index=backup host=veeam01 earliest=11/06:01:00 latest=11/06:02:30
[06.11.2026 01:25:44] <07> Warn  [Veeam.Backup.Service] Request without authentication from 10.20.30.231: method=GetCredentialsRecord -> REJECTED (patched build 12.1.2.172)
[06.11.2026 01:31:12] <03> Info  [Console] User ATLANTICA\svc_backup login FAILED (credentials rotated at 05/11 18:40)
[06.11.2026 01:33:05] <03> Warn  [Repository] Delete backup "Backup-ERP-DB" denied: repository "Repo-Hardened" is immutable until 20.11.2026
[06.11.2026 01:38:02] <11> Warn  [Repository] Remove repository "Repo-Hardened" denied: object lock active
[06.11.2026 01:41:50] <03> Info  [JobManager] Job "Backup-FS01-Diario" untouched. Last success: 06.11.2026 03:14
# Observação: 42 pontos do ERP e 31 do FS01 preservados.
