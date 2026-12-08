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
const ev2 = (rep, day, t) => rep.rows.find((r) => r.day === day).events.find((x) => x.text.includes(t));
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
  assert.equal((await call('GET', '/api/docs/d5-fail', null, P)).s, 404, 'desfechos são retidos até a ramificação liberar');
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
  // ---- ramificações
  const mk = async (name, day) => { const c = await call('POST', '/api/admin/users', { username: name, day }, A); const l = await call('POST', '/api/login', { username: name, password: c.j.password }); return { id: c.j.id, ck: l.ck }; };
  const stateOf = async (id) => (await call('GET', '/api/admin/state', null, A)).j.users.find((u) => u.id === id);
  const act = (id, action, target, day) => call('POST', '/api/admin/users/' + id + '/actions', { action, target, day }, A);
  const b = await mk('aluno2', 2);
  assert.equal((await call('POST', '/api/actions', { action: 'isolate_host' }, b.ck)).s, 400, 'alvo obrigatório');
  assert.equal((await call('POST', '/api/actions', { action: 'isolate_host', target: 'wks-log-0231' }, b.ck)).s, 200);
  await act(b.id, 'disable_account', 'jsilva', 2); await act(b.id, 'kill_vpn_sessions', '', 2);
  let bs = await stateOf(b.id); assert.equal(bs.branch.path.id, 'path-early-eviction'); assert(bs.branch.path.provisional, 'antes do Dia 3 é provisório');
  assert.equal((await call('GET', '/api/docs/d3-br-eviction-logs', null, b.ck)).s, 404);
  await call('PATCH', '/api/admin/users/' + b.id, { day: 3 }, A);
  bs = await stateOf(b.id); assert(bs.branch.path.ready && bs.branch.items.find((i) => i.id === 'path-early-eviction').eligible, 'elegível no Dia 3');
  assert.equal((await call('GET', '/api/docs/d3-br-eviction-logs', null, b.ck)).s, 404, 'modo manual não libera sozinho');
  await call('POST', `/api/admin/users/${b.id}/branches/path-early-eviction`, { op: 'apply' }, A);
  assert.equal((await call('GET', '/api/docs/d3-br-eviction-logs', null, b.ck)).s, 200);
  assert.equal((await call('GET', '/api/docs/d3-egress', null, b.ck)).s, 404, 'evidência do caminho pior some');
  await call('POST', `/api/admin/users/${b.id}/branches/path-early-eviction`, { op: 'undo' }, A);
  assert.equal((await call('GET', '/api/docs/d3-egress', null, b.ck)).s, 200, 'desfazer restaura');
  // modo automático: contenção só no Dia 4
  await call('PUT', '/api/admin/branch-settings', { auto: true }, A);
  const c = await mk('aluno3', 4);
  await act(c.id, 'remove_gpo', '', 4); await act(c.id, 'isolate_host', 'wks-log-0231', 4); await act(c.id, 'disable_account', 'adm.rcosta', 4);
  assert.equal((await call('GET', '/api/docs/d5-success', null, c.ck)).s, 404, 'ainda no Dia 4');
  await call('PATCH', '/api/admin/users/' + c.id, { day: 5 }, A);
  assert.equal((await call('GET', '/api/docs/d5-success', null, c.ck)).s, 200, 'auto libera o desfecho no Dia 5');
  assert.equal((await call('GET', '/api/docs/d5-fail', null, c.ck)).s, 404);
  assert.equal((await stateOf(c.id)).branch.path.id, 'path-pre-detonation');
  const d = await mk('aluno4', 5); await act(d.id, 'close_incident', '', 4); await call('PATCH', '/api/admin/users/' + d.id, { day: 5 }, A);
  assert.equal((await stateOf(d.id)).branch.path.id, 'path-closed-miner'); assert.equal((await call('GET', '/api/docs/d5-br-closed', null, d.ck)).s, 200);
  const e = await mk('aluno5', 5); await call('PATCH', '/api/admin/users/' + e.id, { day: 5 }, A);
  assert.equal((await call('GET', '/api/docs/d5-fail', null, e.ck)).s, 200, 'sem ações cai no caminho padrão');
  assert.equal((await call('GET', '/api/admin/state', null, b.ck)).s, 403);
  // ---- relatório final
  const rep = (await call('GET', '/api/admin/report/' + c.id, null, A)).j;
  assert.equal(rep.path.title, 'Contenção antes da detonação');
  const ev = (day, t) => rep.rows.find((r) => r.day === day).events.find((x) => x.text.includes(t));
  assert(!ev(3, 'LSASS').prevented, 'ações no Dia 4 não evitam o Dia 3'); assert(ev(5, 'tarefa agendada').prevented, 'detonação evitada');
  assert(rep.assessments.some((a) => a.label.includes('GPO') && a.status === 'ideal'));
  assert(rep.discussion.length >= 4);
  const repB = (await call('GET', '/api/admin/report/' + b.id, null, A)).j; // isolou, desabilitou jsilva e matou VPN no Dia 2
  assert(ev2(repB, 3, 'LSASS').prevented && ev2(repB, 4, 'GPO').prevented, 'expulsão precoce evita o resto');
  assert.equal((await call('GET', '/api/report', null, c.ck)).s, 404, 'relatório retido até liberar');
  await call('POST', `/api/admin/users/${c.id}/report`, { released: true }, A);
  const pr = await call('GET', '/api/report', null, c.ck); assert.equal(pr.s, 200); assert.equal(pr.j.score, null, 'nota oculta no relatório do jogador');
  assert.equal((await call('GET', '/api/admin/report/' + c.id, null, c.ck)).s, 403);
  // ---- duas trilhas e relatório da turma
  const cl = (await call('GET', '/api/admin/class', null, A)).j; const prof = (name) => cl.rows.find((r) => r.username === name).profile;
  assert.equal(prof('aluno4'), 'none', 'só close_incident não conta como trilha');
  assert.equal(prof('aluno3'), 'ransom-only'); assert.equal(prof('aluno2'), 'ransom-only');
  const f = await mk('aluno6', 3); await act(f.id, 'remediate_vuln', 'jenkins-ci01', 1);
  const g = await mk('aluno7', 3); await act(g.id, 'isolate_host', 'jenkins-ci01', 1); await act(g.id, 'isolate_host', 'wks-log-0231', 3);
  const h2 = await mk('aluno8', 3); await act(h2.id, 'isolate_host', 'wks-log-0231', 2); await act(h2.id, 'remediate_vuln', 'jenkins', 3);
  const cl2 = (await call('GET', '/api/admin/class', null, A)).j; const p2 = (name) => cl2.rows.find((r) => r.username === name);
  assert.equal(p2('aluno6').profile, 'miner-only'); assert.equal(p2('aluno7').profile, 'miner-then-ransom'); assert.equal(p2('aluno7').delay, 2); assert.equal(p2('aluno8').profile, 'ransom-first');
  assert(cl2.summary.stoppedAtMiner > 0 && cl2.clues.length === 10 && cl2.windows.length === 3);
  assert.equal((await call('GET', '/api/admin/class', null, f.ck)).s, 403);
  assert.equal((await call('GET', '/api/admin/report/' + g.id, null, A)).j.trails.profile, 'miner-then-ransom');
  // ---- ondas, ações liberadas por dia e rótulos neutros
  const w = await mk('aluno9', 0); const docsW = async () => (await call('GET', '/api/docs', null, w.ck)).j.map((d) => d.id);
  await call('POST', '/api/admin/bulk', { userIds: [w.id], day: 2, wave: 1 }, A);
  let ids = await docsW(); assert(ids.includes('d1-falcon-detections'), 'dias anteriores completos'); assert(ids.includes('d2-boletim') && !ids.includes('d2-netscaler'), 'onda 1 do Dia 2 sem os logs');
  await call('POST', '/api/admin/bulk', { userIds: [w.id], day: 2, wave: 2 }, A); ids = await docsW(); assert(ids.includes('d2-netscaler') && ids.includes('d2-wineventlog'));
  await call('POST', '/api/admin/bulk', { userIds: [w.id], day: 2 }, A); assert.equal((await stateOf(w.id)).wave, 9, 'dia sem onda libera tudo');
  ids = await docsW(); assert(ids.includes('d2-chamado-folha') && ids.includes('d2-passagem'), 'onda 2 libera chamado e passagem');
  assert.equal((await call('GET', '/api/docs/d1-dica', null, w.ck)).s, 404, 'dica só quando enviada');
  await call('POST', '/api/admin/bulk', { userIds: [w.id], docId: 'd1-dica', mode: 'allow' }, A); assert.equal((await call('GET', '/api/docs/d1-dica', null, w.ck)).s, 200);
  const cat = (await call('GET', '/api/actions', null, w.ck)).j.catalog.map((a) => a.id);
  assert(cat.includes('isolate_host') && cat.includes('kill_vpn_sessions') && !cat.includes('remove_gpo') && !cat.includes('protect_backups'), 'catálogo respeita o dia');
  assert.equal((await call('POST', '/api/actions', { action: 'remove_gpo' }, w.ck)).s, 400, 'ação ainda indisponível');
  const frm = (await call('GET', '/api/form', null, w.ck)).j; const txt = JSON.stringify(frm).toLowerCase();
  for (const leak of ['ransomware', 'detonação', 'secundário', 'wks-log-0231', 'jsilva', 'gpo', 'minerador']) assert(!txt.includes(leak), 'formulário não pode vazar: ' + leak);
  const guideTxt = JSON.stringify((await call('GET', '/api/docs/d1-briefing', null, w.ck)).j).toLowerCase(); assert(!guideTxt.includes('mais de uma atividade') && !guideTxt.includes('mais perigoso'));
  assert((await call('GET', '/api/admin/state', null, A)).j.guide.length === 5);
  // ---- painel ao vivo e prints sob pedido
  assert.equal((await call('GET', '/api/docs/d2-shot-ns-sessions', null, w.ck)).s, 404, 'print extra só sob pedido');
  assert.equal((await call('GET', '/api/admin/live', null, w.ck)).s, 403, 'painel ao vivo é só admin');
  await call('GET', '/api/docs/d1-falcon-detections', null, w.ck);
  const live = (await call('GET', '/api/admin/live', null, A)).j; const lr = live.rows.find((r) => r.id === w.id);
  assert(lr && lr.sigN.miner >= 1 && lr.sigN.vpn === 0, 'ao vivo mostra minerador aberto e VPN não');
  await call('POST', '/api/admin/bulk', { userIds: [w.id], docId: 'd2-shot-ns-sessions', mode: 'allow' }, A);
  assert.equal((await call('GET', '/api/docs/d2-shot-ns-sessions/image', null, w.ck)).s, 200, 'print liberado sob pedido');
  // ---- pessoas consultáveis (ex-TI, RH, MSP...) e consequências de chamados
  const ppl = (await call('GET', '/api/people', null, w.ck)).j; assert(ppl.some((p) => p.id === 'marcos'));
  const rq = (await call('POST', '/api/requests', { text: 'Marcos, o AnyDesk é homologado?', to: 'marcos' }, w.ck)).j; assert.equal(rq.to, 'marcos');
  assert.equal((await call('POST', '/api/requests', { text: 'pedido qualquer aqui', to: 'inexistente' }, w.ck)).j.to, 'logs');
  const adm2 = (await call('GET', '/api/admin/state', null, A)).j; assert(adm2.npc.ENTRIES.length > 15 && adm2.npc.ENTRIES.every((e) => !e.release || adm2.docs.some((d) => d.id === e.release)));
  const bw = await mk('aluno10', 0); await call('POST', '/api/admin/bulk', { userIds: [bw.id], day: 3 }, A);
  await call('POST', '/api/admin/users/' + bw.id + '/actions', { action: 'kill_vpn_sessions', day: 2 }, A);
  assert((await call('GET', '/api/admin/state', null, A)).j.branches.rules.some((r) => r.id === 'cost-vpn-killed'));
  // ---- volume de ruído, pista falsa e comunicação de crise
  const big = (await call('GET', '/api/admin/docs/d2-netscaler', null, A)).j.body; assert(big.split('\n').length > 1200, 'log com volume');
  assert((big.match(/198\.51\.100\.77/g) || []).length < 40, 'ruído não contém o IP do atacante');
  assert((big.match(/session_id=18423/g) || []).length < 20, 'sessão do ataque continua rara');
  const eg = (await call('GET', '/api/admin/docs/d3-egress', null, A)).j.body; assert(eg.includes('198.51.100.200'));
  const dw = await mk('aluno11', 0); await call('POST', '/api/admin/bulk', { userIds: [dw.id], day: 2, wave: 1 }, A);
  assert((await call('GET', '/api/docs', null, dw.ck)).j.some((d) => d.id === 'd2-ioc-feed'), 'feed na onda 1');
  assert.equal((await call('GET', '/api/docs/d2-br-salesportal', null, dw.ck)).s, 404, 'ficha do CRM só sob pedido');
  assert((await call('GET', '/api/admin/state', null, A)).j.branches.rules.some((r) => r.id === 'cost-decoy-acted'));
  assert.equal((await call('POST', '/api/comms', { kind: 'diretoria', text: 'x'.repeat(80) }, dw.ck)).s, 400, 'comunicação só a partir do Dia 3');
  await call('POST', '/api/admin/bulk', { userIds: [dw.id], day: 3 }, A);
  assert.equal((await call('POST', '/api/comms', { kind: 'diretoria', text: 'curto' }, dw.ck)).s, 400);
  assert.equal((await call('POST', '/api/comms', { kind: 'diretoria', text: 'Situação: acesso não autorizado em investigação. Decisão: autorizar a contenção até as 14h.' }, dw.ck)).s, 200);
  const cml = (await call('GET', '/api/admin/comms', null, A)).j; const ci = cml.items.find((i) => i.username === 'aluno11');
  const gr = (await call('POST', '/api/admin/comms/' + ci.id, { checked: ['situacao', 'decisao'], flags: ['jargao'], note: 'bom', revealed: false }, A)).j; assert.equal(gr.score, 25);
  assert.equal((await call('GET', '/api/comms', null, dw.ck)).j.find((k) => k.id === 'diretoria').mine.grade, null, 'nota oculta até liberar');
  await call('POST', '/api/admin/comms/' + ci.id, { checked: ['situacao', 'decisao'], flags: [], note: 'bom', revealed: true }, A);
  assert.equal((await call('GET', '/api/comms', null, dw.ck)).j.find((k) => k.id === 'diretoria').mine.grade.score, 35);
  const st5 = (await call('GET', '/api/admin/state', null, A)).j; assert.equal(st5.expected.length, 5); assert(st5.events.length >= 10, 'eventos do atacante para a aba Consequências');
  console.log('OK: todos os testes passaram');
})().catch((e) => { console.error('FALHA:', e.message); process.exitCode = 1; }).finally(() => { srv.kill(); fs.rmSync(dir, { recursive: true, force: true }); });
