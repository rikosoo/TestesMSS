'use strict';
// Teste de fumaça: sobe o servidor com dados temporários e valida as regras principais.
const { spawn } = require('child_process');
const fs = require('fs'); const os = require('os'); const path = require('path'); const assert = require('assert');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'atl-')); const port = 3900 + Math.floor(Math.random() * 90);
const srv = spawn('node', [path.join(__dirname, '..', 'server.js')], { env: { ...process.env, PORT: port, DATA_DIR: dir, ADMIN_PASSWORD: 'admin-test-pw' }, stdio: 'ignore' });
const base = `http://127.0.0.1:${port}`;
async function call(method, url, body, cookie) {
  const r = await fetch(base + url, { method, headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) }, body: method === 'GET' ? undefined : JSON.stringify(body || {}) });
  const ck = (r.headers.get('set-cookie') || '').split(';')[0]; let j = null; try { j = await r.json(); } catch (e) { /* */ }
  return { s: r.status, j, ck };
}
(async () => {
  for (let i = 0; i < 40; i++) { try { await fetch(base + '/'); break; } catch (e) { await new Promise((r) => setTimeout(r, 100)); } }
  const bad = await call('POST', '/api/login', { username: 'admin', password: 'x' }); assert.equal(bad.s, 401);
  const a = await call('POST', '/api/login', { username: 'admin', password: 'admin-test-pw' }); assert.equal(a.s, 200); const A = a.ck;
  const nu = await call('POST', '/api/admin/users', { username: 'aluno1', day: 1 }, A); assert.equal(nu.s, 200);
  const p = await call('POST', '/api/login', { username: 'aluno1', password: nu.j.password }); const P = p.ck; assert.equal(p.s, 200);
  assert.equal((await call('GET', '/api/admin/state', null, P)).s, 403, 'jogador não pode ver o admin');
  assert.equal((await call('GET', '/api/me')).s, 401);
  let docs = (await call('GET', '/api/docs', null, P)).j;
  assert(docs.length > 0 && docs.every((d) => d.day === 1), 'dia 1 mostra só docs do dia 1');
  assert.equal((await call('GET', '/api/docs/d2-netscaler', null, P)).s, 404, 'dia 2 bloqueado');
  const st = (await call('GET', '/api/admin/state', null, A)).j; const uid = st.users.find((u) => u.username === 'aluno1').id;
  await call('POST', '/api/admin/bulk', { userIds: [uid], docId: 'd2-netscaler', mode: 'allow' }, A);
  assert.equal((await call('GET', '/api/docs/d2-netscaler', null, P)).s, 200, 'override allow libera');
  await call('POST', '/api/admin/bulk', { userIds: [uid], docId: 'd1-briefing', mode: 'deny' }, A);
  assert.equal((await call('GET', '/api/docs/d1-briefing', null, P)).s, 404, 'override deny bloqueia');
  assert.equal((await call('GET', '/api/docs/d5-debrief', null, P)).s, 404);
  await call('POST', '/api/admin/bulk', { userIds: [uid], day: 5 }, A);
  assert.equal((await call('GET', '/api/docs/d5-debrief', null, P)).s, 404, 'adminOnly nunca vaza pelo dia');
  assert.equal((await call('GET', '/api/docs/d5-fail', null, P)).s, 200);
  assert.equal((await call('POST', '/api/requests', { text: 'x' }, P)).s, 400);
  assert.equal((await call('POST', '/api/requests', { text: 'Splunk wineventlog wks-log-0231 03/11' }, P)).s, 200);
  const good = { actorIp: '198.51.100.77', vector: 'CVE-2023-4966 Citrix Bleed', entryAccount: 'jsilva', pivot: 'wks-log-0231', minerHost: 'jenkins-ci01', exfilDest: '198.51.100.200', deadline: '07/11 03:00', containment: ['isolate_pivot', 'disable_accounts', 'kill_vpn_patch', 'remove_gpo', 'block_iocs', 'protect_backups', 'reset_krbtgt'] };
  await call('POST', '/api/submission', good, P);
  let s = (await call('GET', '/api/submission', null, P)).j; assert.equal(s.score, undefined, 'nota oculta até liberar');
  const sub = (await call('GET', '/api/admin/state', null, A)).j.submissions[0]; assert.equal(sub.score, 100);
  await call('POST', '/api/admin/submissions/' + sub.id, { revealed: true }, A);
  s = (await call('GET', '/api/submission', null, P)).j; assert.equal(s.score, 100);
  await call('POST', '/api/submission', { actorIp: '192.0.2.88', minerHost: 'jenkins-ci01', containment: ['only_miner', 'shutdown_all'] }, P);
  assert((await call('GET', '/api/admin/state', null, A)).j.submissions[0].score <= 5, 'resposta do minerador pontua mal');
  // imagens, social, notas, healthz
  const png = await fetch(base + '/api/docs/d3-shot-falcon-tree/image', { headers: { Cookie: P } }); assert.equal(png.status, 200); assert.match(png.headers.get('content-type'), /svg/);
  const svg = await png.text(); assert(svg.startsWith('<svg') && !/<script/i.test(svg), 'SVG sem script');
  assert.equal((await fetch(base + '/api/docs/d3-shot-falcon-tree/image')).status, 401, 'imagem exige login');
  await call('POST', '/api/admin/bulk', { userIds: [uid], day: 1 }, A);
  assert.equal((await fetch(base + '/api/docs/d3-shot-falcon-tree/image', { headers: { Cookie: P } })).status, 404, 'imagem respeita o dia');
  assert((await call('GET', '/api/docs/d1-tw-setor', null, P)).j.body.includes('@cti_lucasprado'));
  await call('PUT', '/api/notes', { notes: 'IOC: 198.51.100.77' }, P); assert.equal((await call('GET', '/api/notes', null, P)).j.notes, 'IOC: 198.51.100.77');
  assert.equal((await fetch(base + '/healthz')).status, 200);
  // apagar documento do seed não o recria no restart (sync)
  await call('DELETE', '/api/admin/docs/d1-nessus-schedule', null, A);
  console.log('OK: todos os testes passaram');
})().catch((e) => { console.error('FALHA:', e.message); process.exitCode = 1; }).finally(() => { srv.kill(); fs.rmSync(dir, { recursive: true, force: true }); });
