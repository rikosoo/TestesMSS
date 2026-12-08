'use strict';
// Servidor do exercício de resposta a incidentes. Sem dependências externas.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { buildDocs, FORM } = require('./scenario');
const { ACTIONS, GROUPS, RULES } = require('./scenario/branches');
const TL = require('./scenario/timeline');
const { DAY_GUIDE, SIGNALS, NUDGES, EXPECTED } = require('./scenario/guide');
const NPC = require('./scenario/npc');
const COMMS = require('./scenario/comms');

const PORT = Number(process.env.PORT) || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const PUBLIC = path.join(__dirname, 'public');
const SESSION_MS = 12 * 3600 * 1000;

// ------------------------------------------------------------------ banco (JSON)
let db;
function save() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 1), { mode: 0o600 });
  fs.renameSync(tmp, DB_FILE);
}
const uid = () => crypto.randomBytes(6).toString('hex');
function hashPw(pw) {
  const salt = crypto.randomBytes(16);
  return salt.toString('hex') + ':' + crypto.scryptSync(pw, salt, 64).toString('hex');
}
function checkPw(pw, stored) {
  const [s, h] = String(stored).split(':');
  if (!s || !h) return false;
  const a = crypto.scryptSync(String(pw), Buffer.from(s, 'hex'), 64);
  return crypto.timingSafeEqual(a, Buffer.from(h, 'hex'));
}
// Adiciona ao banco os documentos novos do cenário, sem sobrescrever edições nem recriar o que o admin apagou.
function syncSeed() {
  db.deleted = db.deleted || []; let n = 0;
  db.rules = db.rules || []; db.actions = db.actions || []; db.comms = db.comms || []; db.settings = db.settings || { auto: false };
  db.users.forEach((u) => { u.applied = u.applied || {}; if (u.wave === undefined) u.wave = 9; });
  for (const r of RULES) if (!db.rules.some((x) => x.id === r.id)) { db.rules.push(JSON.parse(JSON.stringify(r))); n++; }
  for (const d of buildDocs()) if (!db.docs.some((x) => x.id === d.id) && !db.deleted.includes(d.id)) { db.docs.push(d); n++; }
  if (n) { save(); console.log(`  ${n} documento(s) novo(s) do cenário adicionados.`); }
}
function load() {
  if (fs.existsSync(DB_FILE)) { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); syncSeed(); return; }
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  db = { secret: crypto.randomBytes(32).toString('hex'), users: [], docs: buildDocs(), requests: [], submissions: [], deleted: [], rules: JSON.parse(JSON.stringify(RULES)), actions: [], comms: [], settings: { auto: false } };
  db.users.push({ id: uid(), username: 'admin', name: 'Facilitador', role: 'admin', pw: hashPw(pw), day: 5, overrides: {}, seen: {}, notes: '', applied: {}, active: true, ver: 1 });
  save();
  console.log(`\n  Usuário admin criado.\n  login: admin\n  senha: ${pw}\n  (defina ADMIN_PASSWORD para escolher a senha antes do primeiro start)\n`);
}

// ------------------------------------------------------------------ sessão
const b64 = (s) => Buffer.from(s).toString('base64url');
const sign = (p) => crypto.createHmac('sha256', db.secret).update(p).digest('base64url');
function makeToken(u) { const p = `${u.id}.${Date.now() + SESSION_MS}.${u.ver}`; return b64(p) + '.' + sign(p); }
function readUser(req) {
  const c = (req.headers.cookie || '').split(/;\s*/).find((x) => x.startsWith('sid='));
  if (!c) return null;
  const [pb, sig] = c.slice(4).split('.');
  if (!pb || !sig) return null;
  const p = Buffer.from(pb, 'base64url').toString();
  const good = sign(p);
  if (sig.length !== good.length || !crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(good))) return null;
  const [id, exp, ver] = p.split('.');
  if (Number(exp) < Date.now()) return null;
  const u = db.users.find((x) => x.id === id);
  return u && u.active && String(u.ver) === ver ? u : null;
}
const attempts = new Map();
function throttled(ip) {
  const now = Date.now(); const a = (attempts.get(ip) || []).filter((t) => now - t < 300000);
  attempts.set(ip, a); return a.length >= 10;
}

// ------------------------------------------------------------------ regras do jogo
function visible(user, doc) {
  const ov = user.overrides[doc.id];
  if (ov === 'deny') return false;
  if (ov === 'allow') return true;
  if (doc.adminOnly || doc.branch) return false;
  if (doc.day < user.day) return true;
  return doc.day === user.day && (doc.wave || 1) <= (user.wave ?? 9);
}
const meta = (d) => ({ id: d.id, day: d.day, type: d.type, source: d.source, title: d.title });
const norm = (s) => String(s || '').toLowerCase().replace(/\s+/g, ' ').trim();

function grade(ans) {
  let score = 0; const detail = [];
  for (const f of FORM.fields) {
    const ok = f.answer.some((a) => norm(ans[f.id]).includes(norm(a)));
    if (ok) score += f.weight;
    detail.push({ label: f.label, ok, points: ok ? f.weight : 0, max: f.weight });
  }
  const picked = new Set(ans.containment || []);
  for (const c of FORM.containment) {
    const on = picked.has(c.id);
    if (c.weight > 0) { if (on) score += c.weight; detail.push({ label: c.label, ok: on, points: on ? c.weight : 0, max: c.weight }); }
    else if (on) { score += c.weight; detail.push({ label: c.label, ok: false, points: c.weight, max: 0 }); }
  }
  return { score: Math.max(0, Math.min(100, score)), detail };
}

// ------------------------------------------------------------------ rotas
const routes = [];
const route = (method, re, admin, fn) => routes.push({ method, re, admin, fn });

// ------------------------------------------------------------------ ramificações (só o admin vê)
const ruleById = (id) => db.rules.find((r) => r.id === id);
function condMatch(acts, c) {
  return acts.some((a) => a.action === c.a && a.day <= (c.by ?? 99) && (!c.t || String(c.t).split('|').some((t) => norm(a.target).includes(norm(t)))));
}
function whenMatch(acts, w) {
  w = w || {};
  return (w.all || []).every((c) => condMatch(acts, c)) && (!(w.any || []).length || w.any.some((c) => condMatch(acts, c))) && !(w.none || []).some((c) => condMatch(acts, c));
}
function branchState(u) {
  const acts = db.actions.filter((a) => a.userId === u.id);
  const rules = db.rules.filter((r) => r.enabled !== false);
  const terms = rules.filter((r) => r.terminal).sort((a, b) => a.priority - b.priority);
  const locked = terms.find((r) => u.applied[r.id]);
  const nextTerm = locked ? null : terms.find((r) => r.applyFrom <= u.day && whenMatch(acts, r.when));
  const provisional = terms.find((r) => whenMatch(acts, r.when));
  const pathNow = locked || nextTerm || null;
  const items = rules.map((r) => {
    const matched = whenMatch(acts, r.when); const applied = !!u.applied[r.id]; let eligible = false;
    if (!applied && matched && r.applyFrom <= u.day) eligible = r.terminal ? r === nextTerm : !(r.notPaths || []).includes(pathNow && pathNow.id);
    return { id: r.id, matched, applied, eligible, appliedInfo: u.applied[r.id] ? { at: u.applied[r.id].at, by: u.applied[r.id].by } : null };
  });
  const path = locked || nextTerm || provisional || null;
  return { acts, items, path: path ? { id: path.id, title: path.title, final: !!locked, ready: !!nextTerm, provisional: !locked && !nextTerm } : null };
}
function applyRule(u, r, by) {
  if (u.applied[r.id]) return;
  const prev = {}; const set = (id, val) => { if (!db.docs.some((d) => d.id === id)) return; if (!(id in prev)) prev[id] = u.overrides[id] || null; u.overrides[id] = val; };
  const ef = r.effect || {};
  (ef.deny || []).forEach((id) => set(id, 'deny'));
  if (ef.denyMatch) { const m = ef.denyMatch; db.docs.filter((d) => !d.branch && !d.adminOnly && d.day >= (m.minDay || 1) && (!m.types || m.types.includes(d.type)) && (!m.tags || m.tags.includes(d.tag))).forEach((d) => set(d.id, 'deny')); }
  (ef.allow || []).forEach((id) => set(id, 'allow'));
  u.applied[r.id] = { at: Date.now(), by, prev };
}
function undoRule(u, id) {
  const a = u.applied[id]; if (!a) return;
  for (const [d, p] of Object.entries(a.prev)) { if (p) u.overrides[d] = p; else delete u.overrides[d]; }
  delete u.applied[id];
}
function runAuto(u) {
  if (!db.settings.auto || u.role === 'admin') return;
  let st = branchState(u); const t = st.items.find((i) => i.eligible && ruleById(i.id).terminal);
  if (t) applyRule(u, ruleById(t.id), 'auto');
  st = branchState(u); st.items.filter((i) => i.eligible).forEach((i) => applyRule(u, ruleById(i.id), 'auto'));
}
const actionMeta = (id) => ACTIONS.find((a) => a.id === id);
function addAction(u, body, by) {
  const m = actionMeta(body.action); if (!m) return null;
  const day = by === 'admin' && body.day !== undefined ? clampDay(body.day, 1) : Math.max(1, u.day);
  const a = { id: uid(), userId: u.id, username: u.username, action: m.id, target: String(body.target || '').slice(0, 120), note: String(body.note || '').slice(0, 300), day, at: Date.now(), by };
  db.actions.push(a); runAuto(u); save(); return a;
}
const validRule = (r) => r && typeof r.id === 'string' && /^[\w-]{3,60}$/.test(r.id) && typeof r.title === 'string' && r.when && typeof r.when === 'object' && r.effect && typeof r.effect === 'object' && Number.isInteger(r.applyFrom) && r.applyFrom >= 1 && r.applyFrom <= 5
  && ['all', 'any', 'none'].every((k) => !r.when[k] || (Array.isArray(r.when[k]) && r.when[k].every((c) => c && actionMeta(c.a))))
  && ['allow', 'deny'].every((k) => !r.effect[k] || (Array.isArray(r.effect[k]) && r.effect[k].every((x) => typeof x === 'string')));

route('GET', /^\/api\/actions$/, 'any', (req, res, b, m, ip, u) => send(res, 200, { catalog: ACTIONS.filter((a) => (a.from || 1) <= u.day).map((a) => ({ id: a.id, group: a.group, label: a.label, target: a.target || '' })), groups: GROUPS, mine: db.actions.filter((a) => a.userId === u.id).map((a) => ({ id: a.id, action: a.action, target: a.target, note: a.note, day: a.day, at: a.at })).reverse() }));
route('POST', /^\/api\/actions$/, 'any', (req, res, body, m, ip, u) => {
  if (u.role === 'admin') return send(res, 400, { error: 'Use a tela do usuário para registrar ações em nome de alguém.' });
  const mt = actionMeta(body.action); if (!mt) return send(res, 400, { error: 'Ação inválida.' });
  if (mt.target && !String(body.target || '').trim()) return send(res, 400, { error: 'Informe o alvo da ação (' + mt.target + ').' });
  if (u.day < 1) return send(res, 400, { error: 'Nenhum dia liberado ainda.' });
  if ((mt.from || 1) > u.day) return send(res, 400, { error: 'Ação ainda não disponível.' });
  const a = addAction(u, body, 'player'); send(res, 200, { id: a.id, day: a.day });
});

const pubUser = (u) => ({ id: u.id, username: u.username, name: u.name, role: u.role, day: u.day, active: u.active, reportReleased: !!u.reportReleased });

route('POST', /^\/api\/login$/, null, (req, res, body, _m, ip) => {
  if (throttled(ip)) return send(res, 429, { error: 'Muitas tentativas. Aguarde alguns minutos.' });
  const u = db.users.find((x) => x.username === norm(body.username));
  if (!u || !u.active || !checkPw(body.password, u.pw)) { attempts.get(ip).push(Date.now()); return send(res, 401, { error: 'Usuário ou senha inválidos.' }); }
  const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `sid=${makeToken(u)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}${secure}`);
  send(res, 200, pubUser(u));
});
route('POST', /^\/api\/logout$/, null, (req, res) => { res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); send(res, 200, {}); });
route('GET', /^\/api\/me$/, 'any', (req, res, b, m, ip, u) => send(res, 200, pubUser(u)));
route('GET', /^\/api\/form$/, 'any', (req, res, b, m, ip, u) => send(res, 200, { fields: FORM.fields.map((f) => ({ id: f.id, label: f.label })), containment: FORM.containment.filter((c) => (c.from || 1) <= u.day).map((c) => ({ id: c.id, label: c.label })) }));

route('GET', /^\/api\/docs$/, 'any', (req, res, b, m, ip, u) => send(res, 200, db.docs.filter((d) => visible(u, d)).map((d) => ({ ...meta(d), seen: !!u.seen[d.id] }))));
route('GET', /^\/api\/docs\/([\w-]+)$/, 'any', (req, res, b, m, ip, u) => {
  const d = db.docs.find((x) => x.id === m[1]);
  if (!d || !visible(u, d)) return send(res, 404, { error: 'Documento não encontrado.' });
  if (!u.seen[d.id]) { u.seen[d.id] = Date.now(); save(); }
  send(res, 200, { ...meta(d), body: d.body });
});

// Imagens (SVG): servidas com Content-Type próprio, sem scripts (CSP) e só para quem pode ver o documento.
route('GET', /^\/api\/docs\/([\w-]+)\/image$/, 'any', (req, res, b, m, ip, u) => {
  const d = db.docs.find((x) => x.id === m[1]);
  if (!d || d.type !== 'image' || (u.role !== 'admin' && !visible(u, d))) return send(res, 404, { error: 'Imagem não encontrada.' });
  if (!u.seen[d.id]) { u.seen[d.id] = Date.now(); save(); }
  res.writeHead(200, { ...SEC, 'Content-Type': 'image/svg+xml; charset=utf-8', 'Cache-Control': 'private, no-store', 'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'" });
  res.end(d.body);
});
route('GET', /^\/api\/notes$/, 'any', (req, res, b, m, ip, u) => send(res, 200, { notes: u.notes || '' }));
route('PUT', /^\/api\/notes$/, 'any', (req, res, body, m, ip, u) => { u.notes = String(body.notes || '').slice(0, 30000); save(); send(res, 200, {}); });
route('GET', /^\/api\/people$/, 'any', (req, res) => send(res, 200, NPC.PEOPLE));
route('GET', /^\/api\/requests$/, 'any', (req, res, b, m, ip, u) => send(res, 200, db.requests.filter((r) => r.userId === u.id).reverse()));
route('POST', /^\/api\/requests$/, 'any', (req, res, body, m, ip, u) => {
  const text = String(body.text || '').trim().slice(0, 1000);
  if (text.length < 5) return send(res, 400, { error: 'Descreva o pedido (fonte, host/usuário/IP e janela de tempo).' });
  const to = NPC.PEOPLE.some((p) => p.id === body.to) ? body.to : 'logs';
  const r = { id: uid(), userId: u.id, username: u.username, to, text, at: Date.now(), status: 'pendente', answer: '' };
  db.requests.push(r); save(); send(res, 200, r);
});

route('GET', /^\/api\/submission$/, 'any', (req, res, b, m, ip, u) => {
  const s = db.submissions.filter((x) => x.userId === u.id).pop();
  send(res, 200, s ? { at: s.at, answers: s.answers, ...(s.revealed ? { score: s.score, detail: s.detail } : {}), revealed: !!s.revealed } : null);
});
route('POST', /^\/api\/submission$/, 'any', (req, res, body, m, ip, u) => {
  const clip = (x) => String(x || '').slice(0, 2000);
  const answers = { containment: (Array.isArray(body.containment) ? body.containment : []).filter((c) => FORM.containment.some((x) => x.id === c)), notes: clip(body.notes) };
  FORM.fields.forEach((f) => { answers[f.id] = clip(body[f.id]).slice(0, 300); });
  const g = grade(answers);
  const prev = db.submissions.filter((x) => x.userId === u.id).pop();
  const s = { id: uid(), userId: u.id, username: u.username, at: Date.now(), dayAtSubmit: u.day, answers, score: g.score, detail: g.detail, revealed: false };
  void prev; db.submissions.push(s); save(); send(res, 200, { at: s.at });
});

// ---- admin
route('GET', /^\/api\/admin\/state$/, 'admin', (req, res) => send(res, 200, {
  users: db.users.map((u) => ({ ...pubUser(u), wave: u.wave ?? 9, overrides: u.overrides, seenCount: Object.keys(u.seen).length, branch: u.role === 'admin' ? null : branchState(u) })),
  docs: db.docs.map((d) => ({ ...meta(d), tag: d.tag, adminOnly: !!d.adminOnly, branch: !!d.branch, wave: d.wave || 1, size: d.body.length })),
  guide: DAY_GUIDE, expected: EXPECTED, events: TL.EVENTS, npc: NPC,
  branches: { settings: db.settings, rules: db.rules, actions: ACTIONS, groups: GROUPS },
  requests: db.requests.slice().reverse(),
  submissions: db.submissions.slice().reverse(),
  form: FORM,
}));
route('GET', /^\/api\/admin\/docs\/([\w-]+)$/, 'admin', (req, res, b, m) => {
  const d = db.docs.find((x) => x.id === m[1]); if (!d) return send(res, 404, { error: 'não encontrado' });
  send(res, 200, d);
});
route('POST', /^\/api\/admin\/users$/, 'admin', (req, res, body) => {
  const username = norm(body.username);
  if (!/^[a-z0-9._-]{3,32}$/.test(username)) return send(res, 400, { error: 'Usuário: 3 a 32 caracteres (a-z, 0-9, ponto, hífen, sublinhado).' });
  if (db.users.some((u) => u.username === username)) return send(res, 400, { error: 'Usuário já existe.' });
  const pw = String(body.password || '') || crypto.randomBytes(7).toString('base64url');
  if (pw.length < 8) return send(res, 400, { error: 'Senha com pelo menos 8 caracteres.' });
  const u = { id: uid(), username, name: String(body.name || username).slice(0, 80), role: 'player', pw: hashPw(pw), day: clampDay(body.day ?? 1), overrides: {}, seen: {}, notes: '', applied: {}, wave: 9, active: true, ver: 1 };
  db.users.push(u); save(); send(res, 200, { ...pubUser(u), password: pw });
});
route('PATCH', /^\/api\/admin\/users\/(\w+)$/, 'admin', (req, res, body, m, ip, me) => {
  const u = db.users.find((x) => x.id === m[1]); if (!u) return send(res, 404, { error: 'não encontrado' });
  if (body.day !== undefined) { u.day = clampDay(body.day); u.wave = body.wave === undefined ? 9 : clampWave(body.wave); runAuto(u); }
  else if (body.wave !== undefined) u.wave = clampWave(body.wave);
  if (body.name !== undefined) u.name = String(body.name).slice(0, 80);
  if (body.active !== undefined) { if (u.id === me.id) return send(res, 400, { error: 'Você não pode desativar a si mesmo.' }); u.active = !!body.active; u.ver++; }
  let newPw;
  if (body.resetPassword) { newPw = crypto.randomBytes(7).toString('base64url'); u.pw = hashPw(newPw); u.ver++; }
  save(); send(res, 200, { ...pubUser(u), ...(newPw ? { password: newPw } : {}) });
});
route('DELETE', /^\/api\/admin\/users\/(\w+)$/, 'admin', (req, res, b, m, ip, me) => {
  if (m[1] === me.id) return send(res, 400, { error: 'Você não pode excluir a si mesmo.' });
  db.users = db.users.filter((u) => u.id !== m[1]); save(); send(res, 200, {});
});
// Aplica dia e/ou exceção de documento a vários usuários de uma vez
route('POST', /^\/api\/admin\/bulk$/, 'admin', (req, res, body) => {
  const ids = Array.isArray(body.userIds) ? body.userIds : [];
  const targets = db.users.filter((u) => ids.includes(u.id));
  for (const u of targets) {
    if (body.day !== undefined) { u.day = clampDay(body.day); u.wave = body.wave === undefined ? 9 : clampWave(body.wave); runAuto(u); }
    else if (body.wave !== undefined) u.wave = clampWave(body.wave);
    if (body.docId) {
      if (!db.docs.some((d) => d.id === body.docId)) return send(res, 400, { error: 'documento inexistente' });
      if (body.mode === 'inherit') delete u.overrides[body.docId]; else if (body.mode === 'allow' || body.mode === 'deny') u.overrides[body.docId] = body.mode;
    }
  }
  save(); send(res, 200, { updated: targets.length });
});
route('POST', /^\/api\/admin\/docs$/, 'admin', (req, res, body) => {
  const id = String(body.id || '').toLowerCase();
  if (!/^[\w-]{3,60}$/.test(id)) return send(res, 400, { error: 'ID: 3 a 60 caracteres (letras, números, hífen).' });
  const type = ['news', 'evidence', 'memo', 'social', 'image'].includes(body.type) ? body.type : 'memo';
  const cur = db.docs.find((d) => d.id === id);
  const d = { id, day: clampDay(body.day ?? 1, 1), type, source: String(body.source || '').slice(0, 120), title: String(body.title || id).slice(0, 200), tag: String(body.tag || 'context').slice(0, 20), adminOnly: !!body.adminOnly, branch: !!body.branch, wave: clampWave(body.wave ?? 1), body: String(body.body || '').slice(0, 500000) };
  if (cur) Object.assign(cur, d); else db.docs.push(d);
  save(); send(res, 200, meta(d));
});
route('DELETE', /^\/api\/admin\/docs\/([\w-]+)$/, 'admin', (req, res, b, m) => {
  db.docs = db.docs.filter((d) => d.id !== m[1]); (db.deleted = db.deleted || []).push(m[1]); db.users.forEach((u) => delete u.overrides[m[1]]); save(); send(res, 200, {});
});
route('POST', /^\/api\/admin\/requests\/(\w+)$/, 'admin', (req, res, body, m) => {
  const r = db.requests.find((x) => x.id === m[1]); if (!r) return send(res, 404, { error: 'não encontrado' });
  r.status = ['pendente', 'atendido', 'negado'].includes(body.status) ? body.status : r.status;
  r.answer = String(body.answer || '').slice(0, 1000);
  if (body.releaseDocId) { const u = db.users.find((x) => x.id === r.userId); if (u && db.docs.some((d) => d.id === body.releaseDocId)) u.overrides[body.releaseDocId] = 'allow'; }
  save(); send(res, 200, r);
});
route('POST', /^\/api\/admin\/submissions\/(\w+)$/, 'admin', (req, res, body, m) => {
  const s = db.submissions.find((x) => x.id === m[1]); if (!s) return send(res, 404, { error: 'não encontrado' });
  s.revealed = !!body.revealed; save(); send(res, 200, {});
});

route('POST', /^\/api\/admin\/users\/(\w+)\/actions$/, 'admin', (req, res, body, m) => {
  const u = db.users.find((x) => x.id === m[1]); if (!u) return send(res, 404, { error: 'não encontrado' });
  const a = addAction(u, body, 'admin'); if (!a) return send(res, 400, { error: 'Ação inválida.' }); send(res, 200, a);
});
route('DELETE', /^\/api\/admin\/actions\/(\w+)$/, 'admin', (req, res, b, m) => {
  const a = db.actions.find((x) => x.id === m[1]); db.actions = db.actions.filter((x) => x.id !== m[1]); save(); send(res, 200, { user: a && a.userId });
});
route('POST', /^\/api\/admin\/users\/(\w+)\/branches\/([\w-]+)$/, 'admin', (req, res, body, m) => {
  const u = db.users.find((x) => x.id === m[1]); const r = ruleById(m[2]); if (!u || !r) return send(res, 404, { error: 'não encontrado' });
  if (body.op === 'undo') undoRule(u, r.id); else applyRule(u, r, 'admin');
  save(); send(res, 200, {});
});
route('PUT', /^\/api\/admin\/branch-settings$/, 'admin', (req, res, body) => { db.settings.auto = !!body.auto; if (db.settings.auto) db.users.forEach(runAuto); save(); send(res, 200, db.settings); });
route('PUT', /^\/api\/admin\/rules\/([\w-]+)$/, 'admin', (req, res, body, m) => {
  const i = db.rules.findIndex((r) => r.id === m[1]); if (i < 0) return send(res, 404, { error: 'não encontrado' });
  if (!validRule(body) || body.id !== m[1]) return send(res, 400, { error: 'Regra inválida: confira id, title, when (ações do catálogo), effect e applyFrom (1 a 5).' });
  db.rules[i] = body; save(); send(res, 200, {});
});

// ------------------------------------------------------------------ relatório final por equipe
function firstMatch(acts, c) {
  return acts.filter((a) => a.action === c.a && a.day <= (c.by ?? 99) && (!c.t || String(c.t).split('|').some((t) => norm(a.target).includes(norm(t))))).sort((a, b) => a.day - b.day || a.at - b.at)[0] || null;
}
function trailsOf(acts) {
  const first = (conds) => acts.filter((a) => conds.some((c) => a.action === c.a && (!c.t || String(c.t).split('|').some((t) => norm(a.target).includes(norm(t)))))).sort((a, b) => a.day - b.day || a.at - b.at);
  const mi = first(TL.TRAILS.miner), ra = first(TL.TRAILS.ransom);
  const m = mi[0] || null, r = ra[0] || null;
  let profile = 'none';
  if (m && r) profile = (m.day < r.day || (m.day === r.day && m.at <= r.at)) ? 'miner-then-ransom' : 'ransom-first';
  else if (r) profile = 'ransom-only'; else if (m) profile = 'miner-only';
  const closed = acts.find((a) => a.action === 'close_incident') || null;
  return { profile, ...TL.PROFILES[profile], minerDay: m ? m.day : null, ransomDay: r ? r.day : null, minerCount: mi.length, ransomCount: ra.length, delay: m && r ? r.day - m.day : null, closedDay: closed ? closed.day : null };
}
function buildReport(u, forPlayer) {
  const st = branchState(u); const acts = st.acts.slice().sort((a, b) => a.day - b.day || a.at - b.at);
  const lab = Object.fromEntries(ACTIONS.map((a) => [a.id, a.label]));
  const pathRule = st.path ? ruleById(st.path.id) : null;
  const sub = db.submissions.filter((x) => x.userId === u.id).pop();
  const rows = [1, 2, 3, 4, 5].map((day) => ({
    day, date: TL.DAYS[day],
    events: TL.EVENTS.filter((e) => e.day === day).map((e) => {
      let via = null;
      const clauses = (e.stop || []).filter((w) => whenMatch(acts, { all: (w.all || []).map((c) => ({ ...c, by: Math.min(c.by ?? 99, day - 1) })), any: (w.any || []).map((c) => ({ ...c, by: Math.min(c.by ?? 99, day - 1) })) }) && ((w.all || []).length || (w.any || []).length));
      if (clauses.length) { const w = clauses[0]; via = [...(w.all || []), ...(w.any || [])].map((c) => firstMatch(acts, { ...c, by: Math.min(c.by ?? 99, day - 1) })).filter(Boolean).map((a) => `${lab[a.action]}${a.target ? ' (' + a.target + ')' : ''}, Dia ${a.day}`); }
      if (!via && e.stopPaths && e.stopPaths.some((id) => { const r = ruleById(id); return r && whenMatch(acts, r.when); })) via = ['Contenção completa antes desta etapa'];
      return { time: e.time, kind: e.kind, text: e.text, prevented: via };
    }),
    actions: acts.filter((a) => a.day === day).map((a) => ({ label: lab[a.action] || a.action, target: a.target })),
  }));
  const assessments = [];
  for (const e of TL.ASSESS) {
    const hit = firstMatch(acts, { a: e.a, t: e.t });
    let status;
    if (e.kind === 'bad') { if (!hit) continue; status = 'bad'; }
    else if (e.kind === 'neutral') { if (!hit) continue; status = 'neutral'; }
    else if (!hit) { if (!e.key) continue; status = 'missed'; }
    else status = hit.day <= e.best ? 'ideal' : hit.day <= e.ok ? 'late-ok' : 'late';
    assessments.push({ label: e.label, why: e.why, status, day: hit ? hit.day : null, window: e.best || null, target: hit ? hit.target : '' });
  }
  const clues = TL.CLUES.map((c) => { const d = db.docs.find((x) => x.id === c.id); return { id: c.id, title: d ? d.title : c.id, why: c.why, state: !d ? 'inexistente' : u.seen[c.id] ? 'aberto' : visible(u, d) ? 'não aberto' : 'não liberado' }; });
  const out = {
    team: { username: u.username, name: u.name, day: u.day }, generatedAt: Date.now(),
    path: st.path ? { title: st.path.title, final: st.path.final, summary: pathRule && pathRule.summary, impact: pathRule && pathRule.impact } : null,
    score: sub && (!forPlayer || sub.revealed) ? sub.score : null, scoreDetail: sub && (!forPlayer || sub.revealed) ? sub.detail : null,
    trails: trailsOf(acts), rows, assessments, clues, discussion: (pathRule ? TL.QUESTIONS[pathRule.id] || [] : []).concat(TL.GENERIC_Q),
    decoy: { opened: SIGNALS.decoy.filter((id) => u.seen[id]).length, total: SIGNALS.decoy.length, acted: assessments.some((a) => a.status === 'bad' && /CRM|wks-com-0066|tlemos/.test(a.label)) },
    comms: COMMS.KINDS.map((k) => { const c = latestComm(u.id, k.id); if (!c || !c.grade || (forPlayer && !c.grade.revealed)) return null; return { title: k.title, score: c.grade.score, note: c.grade.note }; }).filter(Boolean),
    stats: { actions: acts.length, cluesOpened: clues.filter((c) => c.state === 'aberto').length, cluesTotal: clues.length },
  };
  return out;
}

route('GET', /^\/api\/admin\/class$/, 'admin', (req, res) => {
  const players = db.users.filter((u) => u.role !== 'admin' && u.active);
  const rows = players.map((u) => {
    const st = branchState(u); const tr = trailsOf(st.acts); const sub = db.submissions.filter((x) => x.userId === u.id).pop();
    const seen = TL.CLUES.filter((c) => u.seen[c.id]).map((c) => c.id);
    return { id: u.id, username: u.username, day: u.day, path: st.path ? st.path.title : null, pathFinal: !!(st.path && st.path.final), score: sub ? sub.score : null, actions: st.acts.length, profile: tr.profile, profileLabel: tr.label, tone: tr.tone, minerDay: tr.minerDay, ransomDay: tr.ransomDay, delay: tr.delay, closedDay: tr.closedDay, cluesOpened: seen.length, seen,
      bad: st.acts.filter((a) => TL.ASSESS.some((e) => e.kind === 'bad' && e.a === a.action && (!e.t || String(e.t).split('|').some((t) => norm(a.target).includes(norm(t)))))).length };
  });
  const n = rows.length; const pct = (k) => (n ? Math.round((100 * k) / n) : 0);
  const count = (f) => rows.filter(f).length;
  const group = (key, label) => Object.entries(rows.reduce((o, r) => { const k = r[key] || 'sem caminho'; o[k] = (o[k] || 0) + 1; return o; }, {})).map(([k, v]) => ({ key: k, label: label ? label(k) : k, n: v, pct: pct(v) })).sort((a, b) => b.n - a.n);
  const rd = rows.filter((r) => r.ransomDay != null).map((r) => r.ransomDay); const sc = rows.filter((r) => r.score != null).map((r) => r.score);
  const avg = (a) => (a.length ? Math.round((10 * a.reduce((x, y) => x + y, 0)) / a.length) / 10 : null);
  send(res, 200, {
    n, rows,
    summary: { stoppedAtMiner: pct(count((r) => r.profile === 'miner-only')), wentStraight: pct(count((r) => r.profile === 'ransom-only' || r.profile === 'ransom-first')), continued: pct(count((r) => r.profile === 'miner-then-ransom')), noneAtAll: pct(count((r) => r.profile === 'none')), avgScore: avg(sc), avgRansomDay: avg(rd), closedEarly: count((r) => r.closedDay != null) },
    profiles: group('profile', (k) => (TL.PROFILES[k] || {}).label || k), paths: group('path'),
    windows: [2, 3, 4].map((d) => ({ day: d, n: count((r) => r.ransomDay != null && r.ransomDay <= d), pct: pct(count((r) => r.ransomDay != null && r.ransomDay <= d)) })),
    clues: TL.CLUES.map((c) => { const k = count((r) => r.seen.includes(c.id)); const d = db.docs.find((x) => x.id === c.id); return { id: c.id, title: d ? d.title : c.id, why: c.why, n: k, pct: pct(k) }; }),
  });
});

// ---- comunicação de crise (a equipe escreve; o facilitador avalia com rubrica)
const latestComm = (userId, kind) => db.comms.filter((c) => c.userId === userId && c.kind === kind).pop() || null;
const commPub = (c) => c && ({ id: c.id, kind: c.kind, text: c.text, at: c.at, versions: db.comms.filter((x) => x.userId === c.userId && x.kind === c.kind).length,
  grade: c.grade && c.grade.revealed ? { score: c.grade.score, note: c.grade.note, hits: COMMS.KINDS.find((k) => k.id === c.kind).rubric.map((r) => ({ label: r.label, ok: c.grade.checked.includes(r.id) })), flags: COMMS.KINDS.find((k) => k.id === c.kind).flags.filter((f) => c.grade.flags.includes(f.id)).map((f) => f.label), model: COMMS.KINDS.find((k) => k.id === c.kind).model } : null });
route('GET', /^\/api\/comms$/, 'any', (req, res, b, m, ip, u) => {
  const kinds = COMMS.KINDS.filter((k) => u.role === 'admin' || u.day >= k.from);
  send(res, 200, kinds.map((k) => ({ id: k.id, title: k.title, to: k.to, prompt: k.prompt, tips: k.tips, mine: commPub(latestComm(u.id, k.id)) })));
});
route('POST', /^\/api\/comms$/, 'any', (req, res, body, m, ip, u) => {
  const k = COMMS.KINDS.find((x) => x.id === body.kind);
  if (!k || (u.role !== 'admin' && u.day < k.from)) return send(res, 400, { error: 'Comunicação indisponível.' });
  const text = String(body.text || '').trim().slice(0, 8000);
  if (text.length < 40) return send(res, 400, { error: 'Escreva a mensagem completa (mínimo de 40 caracteres).' });
  db.comms.push({ id: uid(), userId: u.id, username: u.username, kind: k.id, text, at: Date.now(), day: u.day, grade: null }); save(); send(res, 200, {});
});
route('GET', /^\/api\/admin\/comms$/, 'admin', (req, res) => {
  const latest = new Map(); db.comms.forEach((c) => latest.set(c.userId + c.kind, c));
  send(res, 200, { kinds: COMMS.KINDS, items: [...latest.values()].sort((a, b) => b.at - a.at).map((c) => ({ ...c, versions: db.comms.filter((x) => x.userId === c.userId && x.kind === c.kind).length })) });
});
route('POST', /^\/api\/admin\/comms\/(\w+)$/, 'admin', (req, res, body, m) => {
  const c = db.comms.find((x) => x.id === m[1]); if (!c) return send(res, 404, { error: 'não encontrado' });
  const k = COMMS.KINDS.find((x) => x.id === c.kind);
  const checked = (Array.isArray(body.checked) ? body.checked : []).filter((id) => k.rubric.some((r) => r.id === id));
  const flags = (Array.isArray(body.flags) ? body.flags : []).filter((id) => k.flags.some((f) => f.id === id));
  c.grade = { checked, flags, note: String(body.note || '').slice(0, 1500), revealed: !!body.revealed, score: COMMS.score(c.kind, { checked, flags }) };
  save(); send(res, 200, c.grade);
});

// Painel ao vivo do facilitador: quem já abriu o quê (sem esperar o fim). Só admin.
route('GET', /^\/api\/admin\/live$/, 'admin', (req, res) => {
  const now = Date.now();
  const players = db.users.filter((u) => u.role !== 'admin' && u.active);
  const rows = players.map((u) => {
    const sig = Object.fromEntries(Object.entries(SIGNALS).map(([k, ids]) => [k, ids.filter((id) => u.seen[id]).length + '/' + ids.length]));
    const sigN = Object.fromEntries(Object.entries(SIGNALS).map(([k, ids]) => [k, ids.filter((id) => u.seen[id]).length]));
    const st = branchState(u); const tr = trailsOf(st.acts);
    const visibleDocs = db.docs.filter((d) => visible(u, d) || u.overrides[d.id] === 'allow');
    const unseen = visibleDocs.filter((d) => !u.seen[d.id]).length;
    const reqs = db.requests.filter((r) => r.userId === u.id);
    const stamps = Object.values(u.seen).concat(reqs.map((r) => r.at), st.acts.map((a) => a.at || 0));
    const last = stamps.length ? Math.max(...stamps) : null;
    const n = NUDGES[u.day];
    const nudge = n && sigN.miner > 0 && sigN[n.need] === 0 && tr.profile !== 'ransom-first' && tr.profile !== 'ransom-only' ? { text: n.text, hint: n.hint, sent: u.overrides[n.hint] === 'allow' } : null;
    return { id: u.id, username: u.username, name: u.name, day: u.day, wave: u.wave ?? 9, signals: sig, sigN, unseen, visible: visibleDocs.length, pending: reqs.filter((r) => r.status === 'pendente').length, actions: st.acts.length, profile: tr.profile, profileLabel: tr.label, tone: tr.tone, lastAt: last, idleMin: last ? Math.round((now - last) / 60000) : null, nudge };
  });
  send(res, 200, { now, signals: Object.fromEntries(Object.entries(SIGNALS).map(([k, v]) => [k, v.length])), rows, pendingRequests: db.requests.filter((r) => r.status === 'pendente').length });
});
route('GET', /^\/api\/report$/, 'any', (req, res, b, m, ip, u) => { if (!u.reportReleased) return send(res, 404, { error: 'O relatório ainda não foi liberado pelo facilitador.' }); send(res, 200, buildReport(u, true)); });
route('GET', /^\/api\/admin\/report\/(\w+)$/, 'admin', (req, res, b, m) => { const u = db.users.find((x) => x.id === m[1] && x.role !== 'admin'); if (!u) return send(res, 404, { error: 'não encontrado' }); send(res, 200, buildReport(u, false)); });
route('POST', /^\/api\/admin\/users\/(\w+)\/report$/, 'admin', (req, res, body, m) => { const u = db.users.find((x) => x.id === m[1]); if (!u) return send(res, 404, { error: 'não encontrado' }); u.reportReleased = !!body.released; save(); send(res, 200, {}); });
function clampWave(v) { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.max(1, Math.min(9, n)) : 9; }
function clampDay(v, min = 0) { const n = Math.round(Number(v)); return Number.isFinite(n) ? Math.max(min, Math.min(5, n)) : min; }

// ------------------------------------------------------------------ HTTP
function send(res, code, obj) {
  const s = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(s);
}
const SEC = {
  'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
};
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? '/index.html' : pathname;
  const file = path.normalize(path.join(PUBLIC, rel));
  if (!file.startsWith(PUBLIC + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404, SEC); return res.end('Not found'); }
  res.writeHead(200, { ...SEC, 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
  fs.createReadStream(file).pipe(res);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let n = 0; const chunks = [];
    req.on('data', (c) => { n += c.length; if (n > 1.5e6) { reject(new Error('payload')); req.destroy(); } else chunks.push(c); });
    req.on('end', () => { try { resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}); } catch (e) { reject(e); } });
  });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/healthz') { res.writeHead(200, { 'Content-Type': 'text/plain' }); return res.end('ok'); }
    if (!url.pathname.startsWith('/api/')) return serveStatic(req, res, url.pathname);
    for (const [k, v] of Object.entries(SEC)) res.setHeader(k, v);
    const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
    if (!r) return send(res, 404, { error: 'rota inexistente' });
    const ip = req.socket.remoteAddress || '?';
    let user = null;
    if (r.admin) {
      user = readUser(req);
      if (!user) return send(res, 401, { error: 'Sessão expirada. Entre novamente.' });
      if (r.admin === 'admin' && user.role !== 'admin') return send(res, 403, { error: 'Acesso restrito ao administrador.' });
    }
    let body = {};
    if (req.method !== 'GET') {
      if (!/application\/json/.test(req.headers['content-type'] || '')) return send(res, 415, { error: 'Content-Type deve ser application/json' });
      body = await readBody(req);
    }
    if (!attempts.has(ip)) attempts.set(ip, []);
    r.fn(req, res, body, url.pathname.match(r.re), ip, user);
  } catch (e) {
    if (!res.headersSent) send(res, 400, { error: 'Requisição inválida.' });
  }
});

load();
server.listen(PORT, process.env.HOST || '0.0.0.0', () => console.log(`Servidor em http://localhost:${PORT}`));
