'use strict';
// Volume de ruído: milhares de linhas legítimas e parecidas, para que a equipe precise filtrar.
// Usa um gerador próprio (separado do principal) para não alterar os dados do ataque, e nunca
// usa IPs, contas ou hosts do atacante.

function rng(seed) {
  return function () {
    seed |= 0; seed = (seed + 0x6D2B79F5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const hash = (s) => [...s].reduce((a, c) => (a * 31 + c.charCodeAt(0)) | 0, 7);

module.exports = (X) => {
  const { spl, raw, iso, dstamp, tstamp, T, TO, pad, csvRow } = X;
  const USERS = ['mfernandes', 'cbarros', 'tlima', 'pnogueira', 'agomes', 'lmendes', 'dalmeida', 'fcarvalho', 'bribeiro', 'tlemos', 'vsantos', 'hpaiva', 'egomes', 'nrocha'];
  const ADMINS = ['adm.lmoura', 'adm.tfreitas'];
  const SAAS = ['203.0.113.10', '203.0.113.11', '203.0.113.20', '203.0.113.21', '203.0.113.30', '203.0.113.50', '203.0.113.61', '203.0.113.77', '203.0.113.120', '203.0.113.121'];

  const ctx = (id) => {
    const R = rng(hash(id) ^ 0x51ed);
    const pick = (a) => a[Math.floor(R() * a.length)];
    const int = (a, b) => a + Math.floor(R() * (b - a + 1));
    const between = (a, b) => a + Math.floor(R() * (b - a));
    const wkIp = () => { let ip; do { ip = `10.20.${pick([30, 31, 32])}.${int(2, 250)}`; } while (ip === '10.20.30.231'); return ip; };
    const wk = () => `wks-${pick(['log', 'fin', 'ti', 'com', 'rh'])}-${pad(int(1, 320), 4)}`.replace('0231', '0232');
    const brIp = () => `${pick([177, 179, 186, 187, 189, 191, 200])}.${int(10, 250)}.${int(1, 250)}.${int(1, 250)}`;
    return { R, pick, int, between, wkIp, wk, brIp };
  };
  const bizHour = (c, d0, d1, base = T) => { const d = c.int(d0, d1); const h = c.pick([8, 9, 9, 10, 10, 11, 12, 13, 14, 14, 15, 16, 17, 18]); return base(d, h, c.int(0, 59), c.int(0, 59)); };

  const G = {};

  // FortiGate: tráfego de saída legítimo e ruído de internet (28/10 a 03/11)
  G['d1-fw-network'] = () => {
    const c = ctx('d1-fw-network'); const o = [];
    const f = (t, src, sp, dst, dp, act, pol, sent, rcvd, svc) => o.push(raw(t, `date=${dstamp(t)} time=${tstamp(t)} devname=fw-edge01 srcip=${src} srcport=${sp} dstip=${dst} dstport=${dp} proto=6 action=${act} policy="${pol}" service=${svc} sentbyte=${sent} rcvdbyte=${rcvd}`));
    for (let i = 0; i < 1100; i++) { const t = TO(28, 0) + Math.floor(c.R() * 7 * 86400000); const dp = c.pick([443, 443, 443, 443, 80, 53, 993]); f(t, c.wkIp(), c.int(32000, 60999), c.pick(SAAS), dp, 'accept', 'Internet-Saida', c.int(300, 40000), c.int(500, 400000), dp === 443 ? 'HTTPS' : dp === 53 ? 'DNS' : 'tcp/' + dp); }
    for (let i = 0; i < 360; i++) { const t = TO(28, 0) + Math.floor(c.R() * 7 * 86400000); const dp = c.pick([22, 23, 445, 3389, 8080, 5060, 1433]); f(t, `192.0.2.${c.int(100, 199)}`, c.int(1024, 65000), `203.0.113.${c.int(11, 20)}`, dp, 'deny', 'Deny-Inbound', 0, 0, 'tcp/' + dp); }
    return o;
  };

  // Tomcat access log do Jenkins: monitoramento, conector do WMS e robôs da internet
  G['d1-tomcat-access'] = () => {
    const c = ctx('d1-tomcat-access'); const o = [];
    const mon = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
    const L = (t, ip, req, st, bytes, agent) => { const d = new Date(t); o.push(raw(t, `${ip} - - [${pad(d.getUTCDate())}/${mon[d.getUTCMonth()]}/2026:${tstamp(t)} -0300] "${req}" ${st} ${bytes} "-" "${agent}"`)); };
    const t0 = TO(28, 0);
    for (let k = 0; k < 7 * 96; k++) L(t0 + k * 900000 + c.int(0, 20000), '10.20.9.20', 'GET /jenkins/login HTTP/1.1', 200, 3412, 'Zabbix-HttpAgent/6.0');
    for (let i = 0; i < 330; i++) L(t0 + Math.floor(c.R() * 7 * 86400000), '203.0.113.50', c.pick(['GET /job/wms-build/lastBuild/api/json HTTP/1.1', 'GET /job/wms-deploy/lastBuild/api/json HTTP/1.1', 'GET /queue/api/json HTTP/1.1', 'POST /job/wms-build/build HTTP/1.1']), 200, c.int(600, 21000), 'Jenkins-WMS-Connector/3.2');
    for (let i = 0; i < 260; i++) L(t0 + Math.floor(c.R() * 7 * 86400000), `192.0.2.${c.int(100, 199)}`, c.pick(['GET / HTTP/1.1', 'GET /favicon.ico HTTP/1.1', 'GET /robots.txt HTTP/1.1', 'GET /sitemap.xml HTTP/1.1', 'GET /login HTTP/1.1', 'HEAD / HTTP/1.1']), c.pick([200, 302, 404, 404]), c.int(0, 1400), c.pick(['Mozilla/5.0 (compatible; Googlebot/2.1)', 'Mozilla/5.0 (X11; Linux x86_64)', 'python-requests/2.31', 'Go-http-client/1.1', 'curl/7.81.0']));
    return o;
  };

  // Detecções do Falcon: severidade baixa e informativa de estações
  const falconNoise = (id, d0, d1, n, base = T) => () => {
    const c = ctx(id); const o = [];
    const ev = [['Execution', 'T1204', 'Macro-enabled Office document opened', 'EXCEL.EXE', 'EXCEL.EXE "C:\\Users\\{u}\\Documents\\planilha.xlsm"', 'Low'], ['Execution', 'T1204', 'Potentially unwanted program', 'setup.tmp', 'setup.tmp /SILENT', 'Informational'], ['Defense Evasion', 'T1027', 'Packed executable (low reputation)', 'installer.exe', 'installer.exe /S', 'Low'], ['Discovery', 'T1082', 'System information discovery by admin script', 'powershell.exe', 'powershell.exe -File C:\\Scripts\\inventario.ps1', 'Informational'], ['Persistence', 'T1547.001', 'Run key added by installer', 'msiexec.exe', 'msiexec.exe /i update.msi /qn', 'Low'], ['Execution', 'T1059.001', 'PowerShell with network download (updater)', 'powershell.exe', 'powershell.exe -NoProfile -Command "Invoke-WebRequest https://repo.example/update.zip"', 'Informational']];
    for (let i = 0; i < n; i++) { const t = bizHour(c, d0, d1, base); const e = c.pick(ev); const u = c.pick(USERS); o.push(raw(t, csvRow([iso(t), c.wk(), u, e[5], e[0], e[1], e[2], e[3], e[4].replace('{u}', u), c.pick(['Detected (monitor)', 'Detected (monitor)', 'Allowed (policy)'])]))); }
    return o;
  };
  G['d1-falcon-detections'] = falconNoise('d1-falcon-detections', 28, 31, 170, TO);
  G['d3-falcon-detections'] = falconNoise('d3-falcon-detections', 5, 5, 130);

  // NetScaler: centenas de sessões legítimas
  G['d2-netscaler'] = () => {
    const c = ctx('d2-netscaler'); const o = [];
    const N = (t, ev, f) => o.push(spl(t, 'ns-gw01', 'citrix:netscaler:syslog', { event: ev, ...f }));
    const ua = 'Citrix Secure Access/24.2';
    for (let k = 0; k < 150; k++) {
      const u = c.pick(USERS); const ip = c.brIp(); const sid = 16000 + k * 2; const t0 = T(2, c.int(7, 20), c.int(0, 59), c.int(0, 59)) + (c.R() < 0.45 ? 86400000 : 0);
      N(t0, 'LOGIN', { user: u, client_ip: ip, geo: 'BR', session_id: sid, mfa: 'passed', vpn_ip: `10.99.0.${c.int(15, 250)}`, ua });
      const reqs = c.int(5, 11);
      for (let j = 0; j < reqs; j++) N(t0 + (j + 1) * c.int(60000, 900000), 'HTTPREQUEST', { user: u, session_id: sid, client_ip: ip, geo: 'BR', method: 'GET', uri: c.pick(['/vpn/index.html', '/vpn/api/resources', '/vpn/api/keepalive', '/logon/LogonPoint/tmindex.html']), status: 200, bytes: c.int(900, 22000), ua });
      N(t0 + c.int(1, 3) * 1800000 + c.int(0, 900000), 'TCPCONN', { user: u, session_id: sid, client_ip: ip, geo: 'BR', dst: `10.20.${c.pick([1, 6, 7])}.${c.int(10, 60)}:${c.pick([445, 3389, 443, 1433])}`, note: 'proxy' });
      N(t0 + c.int(2, 9) * 3600000, 'LOGOUT', { user: u, session_id: sid, client_ip: ip, geo: 'BR', reason: c.pick(['user', 'user', 'idle_timeout']) });
    }
    for (let i = 0; i < 55; i++) N(T(c.int(2, 4), c.int(0, 23), c.int(0, 59), c.int(0, 59)), 'LOGIN_FAILED', { user: c.pick(USERS), client_ip: c.brIp(), geo: 'BR', reason: c.pick(['bad_password', 'bad_password', 'mfa_failed']) });
    return o.filter((x) => x.t < T(4, 12));
  };

  // Windows Security: logons e processos legítimos em DCs, servidores e estações
  G['d2-wineventlog'] = () => {
    const c = ctx('d2-wineventlog'); const o = []; const t0 = T(3, 2, 0); const span = 24.5 * 3600000;
    const W = (t, host, code, f) => o.push(spl(t, host, 'WinEventLog:Security', { EventCode: code, ...f }));
    const hosts = ['dc01', 'dc02', 'fs01', 'fs02', 'erp-db01'];
    for (let i = 0; i < 1100; i++) { const t = t0 + Math.floor(c.R() * span); const u = c.pick(USERS); W(t, c.pick(hosts), 4624, { Logon_Type: c.pick([2, 3, 3, 3, 10]), Account_Name: u, Source_Network_Address: c.wkIp(), Workstation_Name: c.wk(), Authentication_Package: 'Kerberos' }); }
    for (let i = 0; i < 700; i++) { const t = t0 + Math.floor(c.R() * span); W(t, c.pick(hosts), 4634, { Logon_Type: 3, Account_Name: c.pick(USERS) }); }
    for (let i = 0; i < 380; i++) { const t = t0 + Math.floor(c.R() * span); W(t, c.pick(['dc01', 'dc02']), 4672, { Account_Name: c.pick(ADMINS), Privileges: 'SeSecurityPrivilege,SeBackupPrivilege' }); }
    for (let i = 0; i < 520; i++) { const t = t0 + Math.floor(c.R() * span); const u = c.pick(USERS); W(t, c.wk(), 4688, { Account_Name: u, New_Process_Name: c.pick(['C:\\Program Files\\Google\\Chrome\\chrome.exe', 'C:\\Program Files\\Microsoft Office\\EXCEL.EXE', 'C:\\Program Files\\Microsoft Office\\OUTLOOK.EXE', 'C:\\Windows\\System32\\notepad.exe', 'C:\\Program Files\\Armazena\\wms-client.exe']), Creator_Process_Name: 'C:\\Windows\\explorer.exe' }); }
    return o;
  };

  // Brute force de RDP: mais negações (o resumo continua o mesmo: 100% negado)
  G['d2-rdp-bruteforce'] = () => {
    const c = ctx('d2-rdp-bruteforce'); const o = [];
    for (let i = 0; i < 900; i++) { const t = T(c.int(2, 4), c.int(0, 23), c.int(0, 59), c.int(0, 59)); o.push(raw(t, `date=${dstamp(t)} time=${tstamp(t)} devname=fw-edge01 srcip=192.0.2.${c.int(100, 250)} dstip=203.0.113.${c.int(11, 20)} dstport=3389 proto=6 action=deny policy="Deny-RDP-Inbound" countconn=${c.int(1, 40)}`)); }
    return o;
  };

  // Kerberos: tráfego normal de tickets AES; alguns RC4 isolados de legados (impressoras)
  G['d3-kerberos'] = () => {
    const c = ctx('d3-kerberos'); const o = [];
    const svcs = ['cifs/fs01', 'cifs/fs02', 'host/erp-db01', 'MSSQLSvc/erp-db01:1433', 'HTTP/intranet', 'ldap/dc01', 'ldap/dc02', 'cifs/veeam01'];
    for (let i = 0; i < 1100; i++) { const t = T(5, 2, 0) + Math.floor(c.R() * 2 * 3600000); o.push(spl(t, 'dc01', 'WinEventLog:Security', { EventCode: c.pick([4769, 4769, 4769, 4768]), Account_Name: c.pick(USERS) + '@ATLANTICA.LOCAL', Service_Name: c.pick(svcs), Ticket_Encryption_Type: '0x12', Client_Address: '::ffff:' + c.wkIp(), Status: '0x0' })); }
    for (let i = 0; i < 14; i++) { const t = T(5, 2, 0) + Math.floor(c.R() * 2 * 3600000); o.push(spl(t, 'dc01', 'WinEventLog:Security', { EventCode: 4769, Account_Name: 'svc_print@ATLANTICA.LOCAL', Service_Name: 'cifs/fs02', Ticket_Encryption_Type: '0x17', Client_Address: '::ffff:10.20.6.14', Status: '0x0' })); }
    for (let i = 0; i < 160; i++) { const t = T(5, 2, 0) + Math.floor(c.R() * 2 * 3600000); o.push(spl(t, 'dc01', 'WinEventLog:Security', { EventCode: 4624, Logon_Type: 3, Account_Name: c.pick(USERS), Source_Network_Address: c.wkIp(), Workstation_Name: c.wk(), Authentication_Package: 'Kerberos' })); }
    return o;
  };

  // Saída de dados: milhares de fluxos pequenos (SaaS, nuvem, atualizações)
  G['d3-egress'] = () => {
    const c = ctx('d3-egress'); const o = [];
    for (let i = 0; i < 1200; i++) { const t = T(5, 20, 0) + Math.floor(c.R() * 10 * 3600000); const dp = c.pick([443, 443, 443, 443, 80, 993, 587]); o.push(raw(t, `date=${dstamp(t)} time=${tstamp(t)} devname=fw-edge01 srcip=${c.wkIp()} dstip=${c.pick(SAAS)} dstport=${dp} proto=6 action=accept policy="Internet-Saida" sentbyte=${c.int(400, 160000)} rcvdbyte=${c.int(800, 900000)} app="${dp === 443 ? 'HTTPS.BROWSER' : 'tcp/' + dp}"`)); }
    return o;
  };

  // SYSVOL / GPO: leitura normal de scripts de logon por estações
  G['d4-gpo'] = () => {
    const c = ctx('d4-gpo'); const o = [];
    for (let i = 0; i < 380; i++) { const t = bizHour(c, 3, 5); o.push(spl(t, 'dc01', 'WinEventLog:Security', { EventCode: 5145, Account_Name: c.pick(USERS), Share_Name: '\\\\*\\SYSVOL', Relative_Target_Name: 'atlantica.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\gpt.ini', Access: 'ReadData', Source_Address: c.wkIp() })); }
    return o;
  };

  return (id) => (G[id] ? G[id]() : []);
};
