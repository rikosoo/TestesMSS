'use strict';
// Servidor do exercício de resposta a incidentes. Sem dependências externas.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { buildDocs, FORM } = require('./scenario');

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
  for (const d of buildDocs()) if (!db.docs.some((x) => x.id === d.id) && !db.deleted.includes(d.id)) { db.docs.push(d); n++; }
  if (n) { save(); console.log(`  ${n} documento(s) novo(s) do cenário adicionados.`); }
}
function load() {
  if (fs.existsSync(DB_FILE)) { db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); syncSeed(); return; }
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  db = { secret: crypto.randomBytes(32).toString('hex'), users: [], docs: buildDocs(), requests: [], submissions: [], deleted: [] };
  db.users.push({ id: uid(), username: 'admin', name: 'Facilitador', role: 'admin', pw: hashPw(pw), day: 5, overrides: {}, seen: {}, notes: '', active: true, ver: 1 });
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
  if (doc.adminOnly) return false;
  return doc.day <= user.day;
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
const pubUser = (u) => ({ id: u.id, username: u.username, name: u.name, role: u.role, day: u.day, active: u.active });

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
route('GET', /^\/api\/form$/, 'any', (req, res) => send(res, 200, { fields: FORM.fields.map((f) => ({ id: f.id, label: f.label })), containment: FORM.containment.map((c) => ({ id: c.id, label: c.label })) }));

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
route('GET', /^\/api\/requests$/, 'any', (req, res, b, m, ip, u) => send(res, 200, db.requests.filter((r) => r.userId === u.id).reverse()));
route('POST', /^\/api\/requests$/, 'any', (req, res, body, m, ip, u) => {
  const text = String(body.text || '').trim().slice(0, 1000);
  if (text.length < 5) return send(res, 400, { error: 'Descreva o pedido (fonte, host/usuário/IP e janela de tempo).' });
  const r = { id: uid(), userId: u.id, username: u.username, text, at: Date.now(), status: 'pendente', answer: '' };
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
  users: db.users.map((u) => ({ ...pubUser(u), overrides: u.overrides, seenCount: Object.keys(u.seen).length })),
  docs: db.docs.map((d) => ({ ...meta(d), tag: d.tag, adminOnly: !!d.adminOnly, size: d.body.length })),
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
  const u = { id: uid(), username, name: String(body.name || username).slice(0, 80), role: 'player', pw: hashPw(pw), day: clampDay(body.day ?? 1), overrides: {}, seen: {}, notes: '', active: true, ver: 1 };
  db.users.push(u); save(); send(res, 200, { ...pubUser(u), password: pw });
});
route('PATCH', /^\/api\/admin\/users\/(\w+)$/, 'admin', (req, res, body, m, ip, me) => {
  const u = db.users.find((x) => x.id === m[1]); if (!u) return send(res, 404, { error: 'não encontrado' });
  if (body.day !== undefined) u.day = clampDay(body.day);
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
    if (body.day !== undefined) u.day = clampDay(body.day);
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
  const d = { id, day: clampDay(body.day ?? 1, 1), type, source: String(body.source || '').slice(0, 120), title: String(body.title || id).slice(0, 200), tag: String(body.tag || 'context').slice(0, 20), adminOnly: !!body.adminOnly, body: String(body.body || '').slice(0, 500000) };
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
