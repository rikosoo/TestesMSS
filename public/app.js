'use strict';
// SPA sem dependências. Todo texto vindo do servidor entra no DOM via textContent (sem innerHTML).
const $app = document.getElementById('app');
const $modal = document.getElementById('modal-root');
let me = null;

// ------------------------------------------------------------ utilidades
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of kids.flat(Infinity)) if (c != null && c !== false) el.append(c.nodeType ? c : document.createTextNode(c));
  return el;
}
async function api(method, url, body) {
  const r = await fetch(url, { method, headers: body ? { 'Content-Type': 'application/json' } : (method === 'GET' ? {} : { 'Content-Type': 'application/json' }), body: method === 'GET' ? undefined : JSON.stringify(body || {}) });
  let j = {}; try { j = await r.json(); } catch (e) { /* vazio */ }
  if (r.status === 401 && url !== '/api/login') { me = null; renderLogin(); throw new Error('sessão'); }
  if (!r.ok) throw new Error(j.error || 'Erro ' + r.status);
  return j;
}
const fmt = (t) => new Date(t).toLocaleString('pt-BR');
const TYPE = { evidence: 'Evidência', news: 'Notícia', memo: 'Comunicado', social: 'Redes sociais', image: 'Captura de tela' };
const TAGS = { hint: 'dica', branch: 'ramificação', core: 'núcleo', 'clue-a': 'pista minerador', 'clue-b': 'pista ransomware', noise: 'ruído', context: 'contexto', outcome: 'desfecho', adminonly: 'só admin' };
function modal(title, content, wide) {
  const close = () => { $modal.textContent = ''; };
  $modal.textContent = '';
  const m = h('div', { class: 'modal' }, h('div', { class: 'row' }, h('h2', { class: 'grow', style: undefined }, title), h('button', { onclick: close }, 'Fechar')), content);
  const bg = h('div', { class: 'modal-bg', onmousedown: (e) => { if (e.target === bg) close(); } }, m);
  $modal.append(bg);
  return close;
}
function toast(msg) { modal('Aviso', h('p', null, msg)); }
function secretModal(title, user, pw) {
  modal(title, h('div', null, h('p', null, 'Usuário: ', h('b', null, user)), h('p', null, 'Senha (mostrada uma única vez): ', h('span', { class: 'pw' }, pw))));
}
const guard = (fn) => async (...a) => { try { await fn(...a); } catch (e) { if (e.message !== 'sessão') toast(e.message); } };

// ------------------------------------------------------------ texto formatado (markdown mínimo e seguro)
function inline(text) {
  const out = []; const re = /(\*\*[^*]+\*\*|`[^`]+`|\*[^*]+\*)/g; let last = 0, m;
  while ((m = re.exec(text))) {
    if (m.index > last) out.push(text.slice(last, m.index));
    const t = m[0];
    out.push(t.startsWith('**') ? h('b', null, t.slice(2, -2)) : t.startsWith('`') ? h('code', null, t.slice(1, -1)) : h('i', null, t.slice(1, -1)));
    last = m.index + t.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}
function renderMd(src) {
  const box = h('div'); const lines = src.split('\n'); let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (!l.trim()) { i++; continue; }
    if (l.startsWith('## ')) { box.append(h('h2', null, inline(l.slice(3)))); i++; }
    else if (l.startsWith('# ')) { box.append(h('h1', null, inline(l.slice(2)))); i++; }
    else if (l.startsWith('> ')) { const q = []; while (i < lines.length && lines[i].startsWith('>')) q.push(lines[i++].replace(/^>\s?/, '')); box.append(h('blockquote', null, inline(q.join(' ')))); }
    else if (/^[-*] /.test(l)) { const ul = h('ul'); while (i < lines.length && /^[-*] /.test(lines[i])) ul.append(h('li', null, inline(lines[i++].slice(2)))); box.append(ul); }
    else if (/^\d+\. /.test(l)) { const ol = h('ol'); while (i < lines.length && /^\d+\. /.test(lines[i])) ol.append(h('li', null, inline(lines[i++].replace(/^\d+\.\s/, '')))); box.append(ol); }
    else if (l.startsWith('|')) {
      const rows = []; while (i < lines.length && lines[i].startsWith('|')) rows.push(lines[i++]);
      const cells = (r) => r.replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
      const t = h('table'); rows.forEach((r, idx) => { if (/^\|[-| ]+\|$/.test(r)) return; t.append(h('tr', null, cells(r).map((c) => h(idx === 0 ? 'th' : 'td', null, inline(c))))); });
      box.append(t);
    } else { const p = []; while (i < lines.length && lines[i].trim() && !/^(#|>|[-*] |\d+\. |\|)/.test(lines[i])) p.push(lines[i++]); box.append(h('p', null, inline(p.join(' ')))); }
  }
  return box;
}
function renderLog(body) {
  const lines = body.replace(/\n$/, '').split('\n');
  const count = h('span', { class: 'mut' });
  const box = h('div', { class: 'log' });
  const els = lines.map((t) => { const d = h('div', { class: 'ln' + (t.startsWith('#') ? ' cm' : '') }); d.dataset.t = t; d.textContent = t; box.append(d); return d; });
  const inp = h('input', { type: 'text', placeholder: 'Filtrar: termos separados por espaço (todos), a|b (qualquer), -termo (excluir). Ex.: 4624 -svc_ 10.20.30' });
  const only = h('input', { type: 'checkbox', checked: true });
  let timer = null;
  function parse(q) { return q.toLowerCase().split(/\s+/).filter(Boolean).map((t) => (t.startsWith('-') && t.length > 1 ? { neg: true, alts: [t.slice(1)] } : { neg: false, alts: t.split('|').filter(Boolean) })); }
  function apply() {
    const terms = parse(inp.value); const pos = terms.filter((x) => !x.neg).flatMap((x) => x.alts).filter(Boolean); let n = 0;
    els.forEach((d) => {
      const lo = d.dataset.t.toLowerCase();
      const hit = terms.every((x) => (x.neg ? !x.alts.some((a) => lo.includes(a)) : x.alts.some((a) => lo.includes(a))));
      d.classList.toggle('hide', !hit && only.checked);
      const t = d.dataset.t; d.textContent = '';
      if (terms.length && hit && pos.length) {
        const marks = []; pos.forEach((a) => { let p = 0, k; while ((k = lo.indexOf(a, p)) >= 0) { marks.push([k, k + a.length]); p = k + a.length; } });
        marks.sort((x, y) => x[0] - y[0]); let p = 0;
        marks.forEach(([a, b]) => { if (a < p) return; d.append(t.slice(p, a), h('mark', null, t.slice(a, b))); p = b; }); d.append(t.slice(p));
      } else d.textContent = t;
      if (hit) n++;
    });
    count.textContent = terms.length ? `${n} de ${lines.length} linhas` : `${lines.length} linhas`;
  }
  inp.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(apply, 150); }); only.addEventListener('change', apply); apply();
  return h('div', null, h('div', { class: 'toolbar' }, inp, h('label', { class: 'chk' }, only, 'só linhas que casam'), count), box);
}
function renderSocial(body) {
  const box = h('div', { class: 'tweets' });
  body.trim().split(/\n\n(?=@)/).forEach((blk) => {
    const [head, ...rest] = blk.split('\n'); const [handle, name, when, likes, rts] = head.split('|').map((x) => x.trim());
    box.append(h('div', { class: 'tweet' }, h('div', { class: 'av' }, (name || '?').replace(/[^A-Za-zÀ-ú]/g, '').slice(0, 1).toUpperCase()),
      h('div', { class: 'tb' }, h('div', null, h('b', null, name), ' ', h('span', { class: 'mut' }, `${handle} · ${when}`)), h('div', { class: 'tt' }, inline(rest.join(' '))), h('div', { class: 'mut tf' }, `♥ ${likes}   ↻ ${rts}`))));
  });
  return box;
}
function docView(d) {
  if (d.type === 'image') return h('div', null, h('div', { class: 'row' }, h('span', { class: 'badge image' }, TYPE.image), h('span', { class: 'badge' }, 'Dia ' + d.day), h('span', { class: 'mut' }, d.source)), h('h2', null, d.title),
    h('div', { class: 'shotbox' }, h('img', { class: 'shot', src: '/api/docs/' + d.id + '/image', alt: d.title })), h('p', { class: 'mut' }, 'Clique com o botão direito para abrir a imagem em outra aba e ampliar.'));
  if (d.type === 'social') return h('div', null, h('div', { class: 'row' }, h('span', { class: 'badge social' }, TYPE.social), h('span', { class: 'badge' }, 'Dia ' + d.day), h('span', { class: 'mut' }, d.source)), h('h2', null, d.title), renderSocial(d.body));
  return h('div', null,
    h('div', { class: 'row' }, h('span', { class: 'badge ' + d.type }, TYPE[d.type] || d.type), h('span', { class: 'badge' }, 'Dia ' + d.day), h('span', { class: 'mut' }, d.source)),
    d.type === 'evidence' && h('h2', null, d.title),
    d.type === 'evidence' ? renderLog(d.body) : h('div', { class: 'doc ' + d.type }, renderMd(d.body)));
}

// ------------------------------------------------------------ login
function renderLogin(err) {
  const u = h('input', { autocomplete: 'username', autofocus: true }); const p = h('input', { type: 'password', autocomplete: 'current-password' });
  const e = h('div', { class: 'err' }, err || '');
  const go = async (ev) => { ev.preventDefault(); try { me = await api('POST', '/api/login', { username: u.value, password: p.value }); boot(); } catch (x) { e.textContent = x.message; } };
  $app.textContent = '';
  $app.append(h('form', { class: 'login card', onsubmit: go }, h('h1', null, 'Caso Atlântica'), h('p', { class: 'mut' }, 'Exercício de resposta a incidentes. Entre com a conta fornecida pelo facilitador.'),
    h('label', null, 'Usuário'), u, h('label', null, 'Senha'), p, e, h('div', { class: 'row' }, h('button', { class: 'primary', type: 'submit' }, 'Entrar'))));
}

// ------------------------------------------------------------ layout comum
function shell(content, side) {
  $app.textContent = '';
  $app.append(
    h('div', { class: 'top' }, h('h1', null, '🕵️ Caso Atlântica · Resposta a Incidentes'), h('span', { class: 'who' }, `${me.name} (${me.role === 'admin' ? 'facilitador' : 'Dia ' + me.day + ' liberado'})`),
      h('button', { class: 'small', onclick: async () => { await api('POST', '/api/logout', {}); me = null; renderLogin(); } }, 'Sair')),
    side ? h('div', { class: 'layout' }, h('aside', null, side), h('main', null, content)) : h('main', null, content));
}
const route = () => (location.hash || '#/').slice(1).split('/').filter(Boolean);

// ------------------------------------------------------------ relatório final
const ST = { ideal: ['ok', 'No ponto ideal'], 'late-ok': ['warn', 'A tempo, fora da janela ideal'], late: ['bad', 'Tarde demais'], missed: ['bad', 'Não feita'], bad: ['bad', 'Prejudicial'], neutral: ['mut', 'Neutra'] };
function renderReport(r) {
  const tl = h('table', { class: 'tl' }, h('tr', null, ['Dia', 'O que o atacante fez', 'O que a equipe fez'].map((x) => h('th', null, x))),
    r.rows.map((row) => h('tr', null,
      h('td', { class: 'dcol' }, h('b', null, 'Dia ' + row.day), h('div', { class: 'mut' }, row.date)),
      h('td', null, row.events.map((e) => h('div', { class: 'ev' + (e.prevented ? ' prev' : '') + (e.kind === 'distracao' ? ' decoy' : '') },
        h('span', { class: 'mut' }, e.time + ' '), e.kind === 'distracao' && h('span', { class: 'badge' }, 'distração'), ' ', e.text,
        e.prevented && h('div', { class: 'ok' }, '✔ Evitado: ' + e.prevented.join('; ')), !e.prevented && e.kind !== 'distracao' && h('div', { class: 'bad small-t' }, '✖ Ocorreu')))),
      h('td', null, row.actions.length ? row.actions.map((a) => h('div', { class: 'ev' }, '• ' + a.label + (a.target ? ` (${a.target})` : ''))) : h('span', { class: 'mut' }, 'Nenhuma ação registrada')))));
  return h('div', { class: 'report' },
    h('div', { class: 'card' }, h('h2', null, 'Relatório final · ' + r.team.username), h('div', { class: 'row' },
      r.path && h('span', { class: 'badge ' + (r.path.final ? 'path-final' : 'path-prov') }, 'Caminho: ' + r.path.title + (r.path.final ? '' : ' (provisório)')), r.score != null && h('span', { class: 'badge' }, 'Nota: ' + r.score + '/100'),
      h('span', { class: 'badge' }, r.stats.actions + ' ações'), h('span', { class: 'badge' }, `${r.stats.cluesOpened}/${r.stats.cluesTotal} pistas abertas`), h('span', { class: 'mut' }, fmt(r.generatedAt))),
      r.path && h('p', null, r.path.summary), r.path && r.path.impact && h('p', { class: 'warn' }, r.path.impact)),
    r.trails && h('div', { class: 'card' }, h('h3', null, 'Duas trilhas: minerador e ransomware'),
      h('div', { class: 'row' }, h('span', { class: 'badge ' + (r.trails.tone === 'ok' ? 'path-final' : r.trails.tone === 'warn' ? 'path-ready' : 'core') }, r.trails.label)),
      h('p', null, r.trails.text),
      h('table', null, h('tr', null, ['Trilha', 'Primeira ação', 'Ações'].map((x) => h('th', null, x))),
        h('tr', null, h('td', null, h('b', null, '1. Minerador'), h('div', { class: 'mut' }, 'jenkins-ci01 · alerta barulhento')), h('td', null, r.trails.minerDay ? 'Dia ' + r.trails.minerDay : 'nunca'), h('td', null, r.trails.minerCount)),
        h('tr', null, h('td', null, h('b', null, '2. Ransomware'), h('div', { class: 'mut' }, 'wks-log-0231 · sinais discretos')), h('td', null, r.trails.ransomDay ? 'Dia ' + r.trails.ransomDay : 'nunca'), h('td', null, r.trails.ransomCount))),
      r.trails.delay != null && h('p', { class: 'mut' }, r.trails.delay > 0 ? `Levou ${r.trails.delay} dia(s) entre tratar o minerador e agir contra o ransomware.` : r.trails.delay === 0 ? 'Agiu nas duas trilhas no mesmo dia.' : `Agiu contra o ransomware ${-r.trails.delay} dia(s) antes de tratar o minerador.`),
      r.trails.closedDay != null && h('p', { class: 'bad' }, `Encerrou o incidente no Dia ${r.trails.closedDay}.`)),
    h('div', { class: 'card' }, h('h3', null, 'Linha do tempo: atacante e equipe'), h('p', { class: 'mut' }, 'Uma ação do Dia N tem efeito ao fim da rodada, então só impede o que acontece a partir do Dia N+1.'), tl),
    h('div', { class: 'card' }, h('h3', null, 'Decisões da equipe'), r.assessments.length ? h('table', null, h('tr', null, ['Decisão', 'Avaliação', 'Por quê'].map((x) => h('th', null, x))),
      r.assessments.map((a) => h('tr', null, h('td', null, a.label + (a.target ? ` (${a.target})` : '')), h('td', { class: ST[a.status][0] }, ST[a.status][1] + (a.day ? ` (Dia ${a.day})` : '') + (a.status === 'missed' && a.window ? ` · janela ideal até o Dia ${a.window}` : a.status === 'late-ok' ? ` · ideal até o Dia ${a.window}` : '')), h('td', { class: 'mut' }, a.why)))) : h('p', { class: 'mut' }, 'Nenhuma decisão para avaliar.')),
    r.decoy && h('div', { class: 'card' }, h('h3', null, 'Pista falsa: o agente do CRM'),
      h('p', null, 'O feed de IOCs e a offense 1033 apontavam para wks-com-0066 e 203.0.113.88. Era o agente SalesPortal (CAB-2291), ativo desde 15/10, antes de qualquer ataque, e o IP era um indicador antigo reatribuído.'),
      h('p', { class: r.decoy.acted ? 'bad' : r.decoy.opened ? 'warn' : 'mut' }, r.decoy.acted ? 'A equipe agiu contra o CRM legítimo: custo de um dia de vendas e foco desviado.' : r.decoy.opened ? `A equipe analisou o material (${r.decoy.opened}/${r.decoy.total}) mas não agiu contra o CRM. Boa checagem.` : 'A equipe não chegou a abrir esse material.')),
    r.comms && r.comms.length ? h('div', { class: 'card' }, h('h3', null, 'Comunicação de crise'), h('table', null, r.comms.map((c) => h('tr', null, h('td', null, c.title), h('td', { class: c.score >= 70 ? 'ok' : c.score >= 40 ? 'warn' : 'bad' }, c.score + '/100'), h('td', { class: 'mut' }, c.note || ''))))) : null,
    h('div', { class: 'card' }, h('h3', null, 'Pistas que levavam ao atacante real'), h('table', null, h('tr', null, ['Material', 'Situação', 'O que mostrava'].map((x) => h('th', null, x))),
      r.clues.map((c) => h('tr', null, h('td', null, c.title), h('td', { class: c.state === 'aberto' ? 'ok' : c.state === 'não aberto' ? 'bad' : 'mut' }, c.state), h('td', { class: 'mut' }, c.why))))),
    r.scoreDetail && h('div', { class: 'card' }, h('h3', null, 'Resposta final: pontuação por item'), h('table', null, r.scoreDetail.map((d) => h('tr', null, h('td', { class: d.ok ? 'ok' : d.points < 0 ? 'bad' : 'mut' }, d.ok ? '✔' : d.points < 0 ? '✖' : '–'), h('td', null, d.label), h('td', null, `${d.points}/${d.max}`))))),
    h('div', { class: 'card' }, h('h3', null, 'Perguntas para discussão'), h('ol', null, r.discussion.map((q) => h('li', null, q)))));
}
let reportFor = null;
async function adminReport() {
  const r = await api('GET', '/api/admin/report/' + reportFor);
  shell(h('div', null, h('div', { class: 'row noprint' }, h('button', { onclick: () => { reportFor = null; renderAdmin(); } }, '← Voltar'), h('button', { class: 'primary', onclick: () => window.print() }, 'Imprimir / salvar PDF')), renderReport(r)));
}
async function reportView() { return h('div', null, h('div', { class: 'row noprint' }, h('button', { class: 'primary', onclick: () => window.print() }, 'Imprimir / salvar PDF')), renderReport(await api('GET', '/api/report'))); }

// ------------------------------------------------------------ jogador
async function renderPlayer() {
  me = await api('GET', '/api/me');
  const [view, arg] = route();
  const docs = await api('GET', '/api/docs');
  const days = [...new Set(docs.map((d) => d.day))].sort();
  const side = h('div', { class: 'nav' },
    h('a', { href: '#/', class: !view ? 'on' : '' }, 'Início'),
    h('a', { href: '#/req', class: view === 'req' ? 'on' : '' }, 'Consultas e pedidos'),
    me.reportReleased && h('a', { href: '#/report', class: view === 'report' ? 'on' : '' }, '📄 Relatório final'),
    h('a', { href: '#/actions', class: view === 'actions' ? 'on' : '' }, 'Ações de resposta'),
    h('a', { href: '#/notes', class: view === 'notes' ? 'on' : '' }, 'Caderno de anotações'),
    me.day >= 3 && h('a', { href: '#/comm', class: view === 'comm' ? 'on' : '' }, 'Comunicação de crise'),
    h('a', { href: '#/answer', class: view === 'answer' ? 'on' : '' }, 'Resposta final'),
    days.map((day) => [h('h3', null, 'Dia ' + day), docs.filter((d) => d.day === day).map((d) => h('a', { href: '#/doc/' + d.id, class: view === 'doc' && arg === d.id ? 'on' : '' }, !d.seen && h('span', { class: 'dot' }), d.title, h('small', null, `${TYPE[d.type]} · ${d.source}`)))]));
  let main;
  if (view === 'doc') { const d = await api('GET', '/api/docs/' + arg).catch(() => null); main = d ? docView(d) : h('p', null, 'Documento indisponível.'); }
  else if (view === 'req') main = await requestsView();
  else if (view === 'comm') main = await commView();
  else if (view === 'notes') main = await notesView();
  else if (view === 'actions') main = await actionsView();
  else if (view === 'report') main = await reportView().catch((e) => h('p', null, e.message));
  else if (view === 'answer') main = await answerView();
  else main = h('div', { class: 'card' }, h('h2', null, 'Bem-vindo(a) ao time de resposta'),
    h('p', null, `Você tem acesso até o Dia ${me.day}. Comece pelo "Dossiê do caso" e pelo "Catálogo de fontes de log". Nem tudo o que chega é relevante, e o que parece mais urgente nem sempre é o mais importante.`),
    h('p', { class: 'mut' }, 'Use o filtro em cada log para seguir um usuário, host ou IP. Quando precisar de outra fonte, vá em "Consultas e pedidos".'));
  shell(main, side);
}
async function requestsView() {
  const list = await api('GET', '/api/requests');
  const people = await api('GET', '/api/people'); const pn = Object.fromEntries(people.map((p) => [p.id, p.name]));
  const to = h('select', null, people.map((p) => h('option', { value: p.id }, p.name)));
  const t = h('textarea', { placeholder: 'Ex. (plataforma): Splunk wineventlog do host wks-log-0231, 03/11 00:00 a 06:00, eventos 4624 e 4688\nEx. (pessoa): Marcos, o AnyDesk é homologado na empresa?' });
  const info = h('p', { class: 'mut' }); const setInfo = () => { const p = people.find((x) => x.id === to.value); info.textContent = p.role + '. ' + p.intro; }; to.addEventListener('change', setInfo); setInfo();
  return h('div', null, h('div', { class: 'card' }, h('h2', null, 'Consultas e pedidos de evidência'), h('p', { class: 'mut' }, 'Escolha com quem quer falar: a plataforma de logs ou alguém da empresa. O facilitador responde e pode liberar um documento junto.'), h('div', { class: 'row' }, h('span', null, 'Para:'), to), info, t,
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: guard(async () => { await api('POST', '/api/requests', { text: t.value, to: to.value }); renderPlayer(); }) }, 'Enviar'))),
    h('div', { class: 'card' }, h('h3', null, 'Seus pedidos'), list.length ? h('table', null, h('tr', null, ['Quando', 'Para', 'Pedido', 'Status', 'Resposta'].map((x) => h('th', null, x))), list.map((r) => h('tr', null, h('td', null, fmt(r.at)), h('td', null, pn[r.to || 'logs'] || r.to), h('td', null, r.text), h('td', null, r.status), h('td', null, r.answer || '—')))) : h('p', { class: 'mut' }, 'Nenhum pedido ainda.')));
}
async function actionsView() {
  const { catalog, groups, mine } = await api('GET', '/api/actions');
  const label = Object.fromEntries(catalog.map((a) => [a.id, a.label]));
  const cards = groups.map((g) => h('div', { class: 'card' }, h('h3', null, g), catalog.filter((a) => a.group === g).map((a) => {
    const t = a.target ? h('input', { placeholder: a.target }) : null;
    return h('div', { class: 'row act' }, h('div', { class: 'grow' }, a.label), t, h('button', { class: 'small' + (g === 'Medidas extremas' ? ' danger' : ''), onclick: guard(async () => {
      if (!confirm('Registrar esta ação? Ela não pode ser desfeita por você.\n\n' + a.label + (t ? '\nAlvo: ' + t.value : ''))) return;
      await api('POST', '/api/actions', { action: a.id, target: t ? t.value : '' }); toast('Ação registrada.'); renderPlayer();
    }) }, 'Registrar'));
  })));
  return h('div', null, h('div', { class: 'card' }, h('h2', null, 'Ações de resposta'),
    h('p', null, 'Registre aqui o que o time decidiu fazer. Cada ação conta para o dia em que você está (Dia ' + me.day + ') e tem efeito ao fim da rodada: ela muda o que acontece a partir do dia seguinte. O que ela causa é revelado pelos materiais que o facilitador libera.'),
    h('p', { class: 'mut' }, 'Escolha com critério: ações erradas ou exageradas também têm consequências.')),
    cards,
    h('div', { class: 'card' }, h('h3', null, 'Ações já registradas'), mine.length ? h('table', null, h('tr', null, ['Dia', 'Ação', 'Alvo', 'Quando'].map((x) => h('th', null, x))), mine.map((a) => h('tr', null, h('td', null, a.day), h('td', null, label[a.action]), h('td', null, a.target || '—'), h('td', null, fmt(a.at))))) : h('p', { class: 'mut' }, 'Nenhuma ainda.')));
}
async function notesView() {
  const cur = await api('GET', '/api/notes');
  const t = h('textarea', { class: 'notes', placeholder: 'Linha do tempo, IOCs (IPs, contas, hosts, hashes), hipóteses e o que já foi descartado como ruído.' }); t.value = cur.notes;
  const st = h('span', { class: 'mut' });
  const save = guard(async () => { await api('PUT', '/api/notes', { notes: t.value }); st.textContent = 'Salvo às ' + new Date().toLocaleTimeString('pt-BR'); });
  t.addEventListener('blur', save);
  return h('div', { class: 'card' }, h('h2', null, 'Caderno de anotações'), h('p', { class: 'mut' }, 'Só você vê. Salva ao sair do campo ou pelo botão.'), t, h('div', { class: 'row' }, h('button', { class: 'primary', onclick: save }, 'Salvar'), st));
}
async function answerView() {
  const [form, prev] = await Promise.all([api('GET', '/api/form'), api('GET', '/api/submission')]);
  const a = (prev && prev.answers) || {}; const inputs = {};
  const checks = form.containment.map((c) => { const i = h('input', { type: 'checkbox', checked: (a.containment || []).includes(c.id) }); inputs[c.id] = i; return h('label', { class: 'chk' }, i, c.label); });
  const notes = h('textarea', { placeholder: 'Resumo da linha do tempo, evidências, hipóteses e o que foi descartado como ruído.' }); notes.value = a.notes || '';
  const fields = form.fields.map((f) => { const i = h('input', { value: a[f.id] || '' }); inputs[f.id] = i; return [h('label', null, f.label), i]; });
  return h('div', { class: 'card' }, h('h2', null, 'Resposta final'),
    h('p', { class: 'mut' }, prev ? `Última resposta enviada em ${fmt(prev.at)}. Você pode reenviar; vale a mais recente.` : 'Você pode reenviar quantas vezes quiser; vale a mais recente.'),
    prev && prev.revealed && h('p', { class: 'ok' }, `Pontuação liberada pelo facilitador: ${prev.score}/100`),
    fields, h('h3', null, 'Ações de contenção'), checks, h('label', null, 'Justificativa'), notes,
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: guard(async () => {
      const body = { notes: notes.value, containment: form.containment.filter((c) => inputs[c.id].checked).map((c) => c.id) };
      form.fields.forEach((f) => { body[f.id] = inputs[f.id].value; });
      await api('POST', '/api/submission', body); toast('Resposta registrada.'); renderPlayer();
    }) }, 'Enviar resposta')));
}

// ------------------------------------------------------------ admin: roteiro por dia
const waveOptions = (cur) => [9, 1, 2].map((w) => h('option', { value: w, selected: w === cur }, w === 9 ? 'Todas as ondas' : w === 1 ? 'Onda 1 · 10:00' : 'Onda 2 · 18:00'));
function adminGuide() {
  const players = adm.users.filter((u) => u.role !== 'admin' && u.active);
  const ids = players.map((u) => u.id);
  const release = guard(async (body, msg) => { if (!ids.length) throw new Error('Não há jogadores ativos.'); await api('POST', '/api/admin/bulk', { userIds: ids, ...body }); toast(msg + ' (' + ids.length + ' jogador(es))'); renderAdmin(); });
  const dtag = (d) => d.tag === 'noise' ? h('span', { class: 'badge noise' }, 'ruído') : d.tag === 'core' ? h('span', { class: 'badge core' }, 'núcleo') : d.tag === 'clue-a' || d.tag === 'clue-b' ? h('span', { class: 'badge clue-b' }, 'pista') : null;
  const docRow = (d) => h('div', { class: 'gdoc' }, h('span', { class: 'badge ' + d.type }, TYPE[d.type]), ' ', d.title, ' ', dtag(d));
  const cur = (day) => { const at = players.filter((u) => u.day === day); return at.length ? `${at.length} jogador(es) neste dia` : ''; };
  return h('div', null,
    h('div', { class: 'card' }, h('h2', null, 'Roteiro do facilitador'),
      h('p', null, 'Esta aba é só sua. Cada dia tem uma história (para você contar), o objetivo, as pistas escondidas e a ordem sugerida de liberação em duas publicações (10:00 e 18:00). Os jogadores só recebem informações e nunca são avisados de que existe mais de um incidente.'),
      h('p', { class: 'mut' }, 'Os botões liberam para todos os jogadores ativos. Para liberar só para algumas equipes, use a aba Usuários. Onda 1 = publicação das 10:00, onda 2 = publicação das 18:00.')),
    adm.guide.map((g) => {
      const docs = adm.docs.filter((d) => d.day === g.day && !d.branch && !d.adminOnly);
      const hint = g.hint && adm.docs.find((d) => d.id === g.hint.id);
      return h('div', { class: 'card' },
        h('div', { class: 'row' }, h('h3', { class: 'grow' }, `Dia ${g.day} · ${g.date} · ${g.title}`), h('span', { class: 'mut' }, cur(g.day))),
        h('h4', null, 'História (para contar à turma)'), h('p', null, g.story),
        h('h4', null, 'Objetivo da rodada'), h('p', null, g.goal),
        h('p', { class: 'warn' }, '🎙 ' + g.say),
        h('h4', null, 'Pistas escondidas (só você sabe)'), h('ul', null, g.hidden.map((x) => h('li', null, x))),
        h('h4', null, 'Observe na sala'), h('ul', null, g.observe.map((x) => h('li', null, x))),
        g.waves.length ? h('div', null, h('h4', null, 'Documentos por onda'),
          g.waves.map((w) => h('div', { class: 'wave' }, h('div', { class: 'row' }, h('b', { class: 'grow' }, `Onda ${w.n} · ${w.when}`), h('button', { class: 'small primary', onclick: () => release({ day: g.day, wave: w.n }, `Dia ${g.day}, onda ${w.n} liberada`) }, `Liberar Dia ${g.day} · onda ${w.n}`)),
            h('div', { class: 'mut' }, w.note), docs.filter((d) => (d.wave || 1) === w.n).map(docRow))),
          h('div', { class: 'row' }, h('button', { class: 'small', onclick: () => release({ day: g.day }, `Dia ${g.day} liberado por inteiro`) }, `Liberar Dia ${g.day} inteiro`))) : h('p', { class: 'mut' }, 'O desfecho é liberado pela aba Ramificações.'),
        hint && h('div', { class: 'wave' }, h('div', { class: 'row' }, h('b', { class: 'grow' }, 'Dica (opcional): ' + hint.title), h('button', { class: 'small', onclick: () => release({ docId: hint.id, mode: 'allow' }, 'Dica enviada') }, 'Enviar dica a todos')), h('div', { class: 'mut' }, 'Quando: ' + g.hint.when)),
        h('p', { class: 'mut' }, g.decisions));
    }));
}

// ------------------------------------------------------------ comunicação de crise
async function commView() {
  const kinds = await api('GET', '/api/comms');
  return h('div', null, h('div', { class: 'card' }, h('h2', null, 'Comunicação de crise'), h('p', { class: 'mut' }, 'Em um incidente real, comunicar bem é parte da resposta. Escreva a mensagem para cada público com o que você sabe hoje. Pode reenviar quantas vezes quiser: vale a última versão. O facilitador avalia.')),
    kinds.map((k) => {
      const t = h('textarea', { rows: 12, placeholder: 'Escreva a mensagem aqui…' }); t.value = k.mine ? k.mine.text : '';
      const cnt = h('span', { class: 'mut' }); const upd = () => { cnt.textContent = (t.value.trim() ? t.value.trim().split(/\s+/).length : 0) + ' palavras'; }; t.addEventListener('input', upd); upd();
      const g = k.mine && k.mine.grade;
      return h('div', { class: 'card' }, h('h3', null, k.title), h('div', { class: 'mut' }, 'Destinatário: ' + k.to), h('p', null, k.prompt), h('p', { class: 'mut' }, 'Dicas: ' + k.tips), t,
        h('div', { class: 'row' }, h('button', { class: 'primary', onclick: guard(async () => { await api('POST', '/api/comms', { kind: k.id, text: t.value }); toast('Mensagem enviada.'); renderPlayer(); }) }, k.mine ? 'Enviar nova versão' : 'Enviar'), cnt, k.mine && h('span', { class: 'mut' }, `Última versão: ${fmt(k.mine.at)} (${k.mine.versions} enviada(s))`)),
        g && h('div', { class: 'card' }, h('h4', null, `Avaliação do facilitador: ${g.score}/100`), g.note && h('p', null, g.note),
          h('ul', null, g.hits.map((x) => h('li', { class: x.ok ? 'ok' : 'bad' }, (x.ok ? '✔ ' : '✖ ') + x.label)), g.flags.map((f) => h('li', { class: 'bad' }, '⚠ ' + f))),
          h('details', null, h('summary', { class: 'mut' }, 'Ver um exemplo de boa mensagem'), h('pre', { class: 'log' }, g.model))));
    }));
}
function adminComms() {
  const box = h('div', null, h('p', { class: 'mut' }, 'Carregando…'));
  api('GET', '/api/admin/comms').then((d) => {
    if (!d.items.length) return box.replaceChildren(h('p', { class: 'mut' }, 'Nenhuma comunicação enviada ainda. Os jogadores escrevem em "Comunicação de crise" (Dia 3 em diante).'));
    box.replaceChildren(...d.items.map((c) => {
      const k = d.kinds.find((x) => x.id === c.kind); const g = c.grade || { checked: [], flags: [], note: '', revealed: false, score: null };
      const chk = (list, cur) => list.map((r) => { const i = h('input', { type: 'checkbox', checked: cur.includes(r.id) }); i.dataset.id = r.id; return h('label', { class: 'chk' }, i, `${r.label} (${r.weight > 0 ? '+' : ''}${r.weight})`); });
      const rub = chk(k.rubric, g.checked); const fl = chk(k.flags, g.flags); const note = h('textarea', { rows: 2, placeholder: 'Comentário para a equipe (opcional)' }); note.value = g.note || '';
      const rev = h('input', { type: 'checkbox', checked: g.revealed });
      const ids = (els) => els.map((l) => l.querySelector('input')).filter((i) => i.checked).map((i) => i.dataset.id);
      return h('div', { class: 'card' }, h('div', { class: 'row' }, h('b', null, c.username), h('span', { class: 'badge' }, k.title), h('span', { class: 'mut' }, `${fmt(c.at)} · ${c.versions} versão(ões)`), h('span', { class: 'grow' }), g.score != null && h('b', { class: g.score >= 70 ? 'ok' : g.score >= 40 ? 'warn' : 'bad' }, g.score + '/100')),
        h('pre', { class: 'log' }, c.text), h('div', { class: 'cols' }, h('div', null, h('h4', null, 'Rubrica'), rub), h('div', null, h('h4', null, 'Alertas'), fl)), note,
        h('div', { class: 'row' }, h('label', { class: 'chk' }, rev, 'nota visível ao jogador'), h('button', { class: 'primary small', onclick: guard(async () => { const r = await api('POST', '/api/admin/comms/' + c.id, { checked: ids(rub), flags: ids(fl), note: note.value, revealed: rev.checked }); toast('Avaliação salva: ' + r.score + '/100'); adm = null; renderAdmin(); }) }, 'Salvar avaliação'),
          h('details', null, h('summary', { class: 'mut' }, 'Exemplo de boa mensagem'), h('pre', { class: 'log' }, k.model))));
    }));
  }).catch(() => {});
  return box;
}

// ------------------------------------------------------------ admin: esperado e consequências
const tgt = (t) => String(t || '').split('|').join(' ou ');
function condLine(c, act) { return `${act[c.a] || c.a}${c.t ? ' [' + tgt(c.t) + ']' : ''}${c.by ? ` até o Dia ${c.by}` : ''}`; }
function whenText(w, act) {
  const p = [];
  if (w && w.all && w.all.length) p.push('Fez tudo: ' + w.all.map((c) => condLine(c, act)).join(' + '));
  if (w && w.any && w.any.length) p.push('Fez qualquer uma: ' + w.any.map((c) => condLine(c, act)).join(' | '));
  if (w && w.none && w.none.length) p.push('E não fez: ' + w.none.map((c) => condLine(c, act)).join(' | '));
  return p.length ? p.join('. ') : 'Quando nenhum caminho anterior se aplica (último recurso).';
}
function adminExpected() {
  const act = Object.fromEntries(adm.branches.actions.map((a) => [a.id, a.label])); const dt = Object.fromEntries(adm.docs.map((d) => [d.id, d.title]));
  const trl = { minerador: ['Minerador', 'clue-a'], ransomware: ['Ransomware', 'clue-b'], ruido: ['Ruído', 'noise'] };
  const li = (x, cls) => h('li', { class: cls }, x.a ? (act[x.a.split(' ')[0]] || x.a) + (x.t ? ` · ${x.t}` : '') : x);
  const actList = (title, arr, cls) => arr.length ? h('div', null, h('h5', null, title), h('ul', null, arr.map((x) => h('li', { class: cls }, (act[x.a.split(' ')[0]] || x.a) + (x.t ? ` · ${x.t}` : (x.a.includes(' ') ? ' ' + x.a.slice(x.a.indexOf(' ')) : '')))))) : null;
  return h('div', null, h('div', { class: 'card' }, h('h2', null, 'O que esperar de uma boa equipe'), h('p', { class: 'mut' }, 'Para cada dia: o que descobrir, as ações esperadas, o que pode e não pode, e o que a comunicação deve conter. Use para acompanhar a turma e no debrief.')),
    adm.expected.map((e) => h('div', { class: 'card' }, h('h3', null, `Dia ${e.day} · ${e.headline}`),
      h('h4', null, 'Esperar que achem'), h('ul', null, e.find.map((f) => h('li', null, h('span', { class: 'badge ' + trl[f.tr][1] }, trl[f.tr][0]), ' ', f.t, h('div', { class: 'mut' }, 'Onde: ' + f.docs.map((i) => dt[i] || i).join(' · '))))),
      h('div', { class: 'cols' }, actList('Ações esperadas', e.act.ideal, 'ok'), actList('Pontos extras', e.act.bonus, 'warn'), actList('Erros', e.act.bad, 'bad')),
      h('p', null, h('b', null, 'Resposta final: '), e.answer), h('p', null, h('b', null, 'Comunicação: '), e.comms), h('p', { class: 'warn' }, h('b', null, 'Sucesso: '), e.success))));
}
function adminConseq() {
  const act = Object.fromEntries(adm.branches.actions.map((a) => [a.id, a.label])); const dt = Object.fromEntries(adm.docs.map((d) => [d.id, d.title]));
  const rules = adm.branches.rules; const paths = rules.filter((r) => r.terminal).sort((a, b) => a.priority - b.priority); const inter = rules.filter((r) => !r.terminal);
  const stopText = (e) => { const p = (e.stop || []).map((w) => whenText({ all: w.all, any: w.any }, act)); if (e.stopPaths) p.push('Contenção completa (caminhos finais antecipados)'); return p; };
  const docList = (ids) => (ids || []).map((i) => dt[i] || i);
  const cards = [1, 2, 3, 4].map((day) => {
    const ev = adm.events.filter((x) => x.day === day); const cs = inter.filter((r) => r.applyFrom === day);
    const biz = adm.docs.filter((d) => d.day === day && !d.branch && !d.adminOnly && /-chamado-/.test(d.id));
    return h('div', { class: 'card' }, h('h3', null, `Dia ${day}`),
      h('h4', null, 'O que o atacante faz se ninguém impedir'), ev.length ? h('ul', null, ev.map((x) => h('li', null, h('span', { class: 'badge ' + (x.kind === 'distracao' ? 'noise' : 'clue-b') }, x.kind === 'distracao' ? 'distração' : 'ataque'), ` ${x.time} · ${x.text}`,
        stopText(x).length ? h('div', { class: 'ok' }, 'Impedido se a equipe: ' + stopText(x).join('  ·  ou  ·  ')) : h('div', { class: 'mut' }, 'Não depende da equipe.')))) : h('p', { class: 'mut' }, 'Nenhum evento novo.'),
      biz.length ? h('div', null, h('h4', null, 'Pressão do negócio (chamados da rodada)'), h('ul', null, biz.map((d) => h('li', null, d.title)))) : null,
      h('h4', null, `Consequências das ações da equipe que aparecem no Dia ${day}`), cs.length ? cs.map((r) => h('div', { class: 'conseq' }, h('div', null, h('b', null, r.title), r.id.startsWith('cost-') && h('span', { class: 'badge branch' }, ' custo de negócio'), r.enabled === false && h('span', { class: 'badge' }, ' desligada')), h('div', null, r.summary), h('div', { class: 'mut' }, 'Quando: ' + whenText(r.when, act)),
        (r.effect.allow || []).length ? h('div', { class: 'ok' }, 'Libera: ' + docList(r.effect.allow).join(' · ')) : null, (r.effect.deny || []).length ? h('div', { class: 'bad' }, 'Esconde: ' + docList(r.effect.deny).join(' · ')) : null)) : h('p', { class: 'mut' }, 'Nenhuma consequência intermediária nesta rodada.'));
  });
  return h('div', null, h('div', { class: 'card' }, h('h2', null, 'Consequências dia a dia'), h('p', { class: 'mut' }, 'O que acontece se a equipe agir ou não agir. Uma ação do Dia N tem efeito ao fim da rodada, então só altera o que acontece a partir do Dia N+1. Os textos vêm das regras da aba Ramificações; editar lá atualiza aqui.')), cards,
    h('div', { class: 'card' }, h('h3', null, 'Desfechos finais (Dia 5): vale o primeiro que atender'), paths.map((r) => h('div', { class: 'conseq' }, h('div', null, h('b', null, `${r.priority}. ${r.title}`), h('span', { class: 'badge' }, ` a partir do Dia ${r.applyFrom}`)), h('div', null, r.summary), r.impact && h('div', { class: 'warn' }, 'Impacto: ' + r.impact), h('div', { class: 'mut' }, 'Quando: ' + whenText(r.when, act)), (r.effect.allow || []).length ? h('div', { class: 'ok' }, 'Libera: ' + docList(r.effect.allow).join(' · ')) : null))));
}

// ------------------------------------------------------------ admin: painel ao vivo
function adminLive() {
  const box = h('div', null, h('p', { class: 'mut' }, 'Carregando…'));
  const draw = (d) => {
    const pill = (n, tot, label) => h('span', { class: 'pill ' + (n ? 'on' : '') }, `${label} ${n}/${tot}`);
    const rows = d.rows.slice().sort((a, b) => (b.nudge ? 1 : 0) - (a.nudge ? 1 : 0) || a.username.localeCompare(b.username));
    box.replaceChildren(
      h('div', { class: 'card' }, h('h2', null, 'Painel ao vivo (só você vê)'),
        h('p', { class: 'mut' }, 'Atualiza a cada 8 s. Cada trilha mostra quantos documentos daquela trilha a equipe já abriu. A equipe que abriu o minerador e ainda não olhou a VPN aparece em destaque, com o botão de dica.'),
        h('p', null, `${d.rows.length} equipe(s) ativa(s) · ${d.pendingRequests} pedido(s) pendente(s)`)),
      h('div', { class: 'card' }, h('table', null,
        h('thead', null, h('tr', null, ['Equipe', 'Dia', 'Minerador', 'VPN', 'Estação interna', 'Dados / backup', 'Pista falsa', 'Não lidos', 'Ações', 'Perfil', 'Parada há', ''].map((x) => h('th', null, x)))),
        h('tbody', null, rows.map((r) => h('tr', { class: r.nudge && !r.nudge.sent ? 'hot' : '' },
          h('td', null, h('b', null, r.username), r.pending ? h('span', { class: 'badge noise' }, ' ' + r.pending + ' pedido') : null),
          h('td', null, r.day + (r.wave < 9 ? '·O' + r.wave : '')),
          h('td', null, pill(r.sigN.miner, d.signals.miner, '')), h('td', null, pill(r.sigN.vpn, d.signals.vpn, '')), h('td', null, pill(r.sigN.pivot, d.signals.pivot, '')), h('td', null, pill(r.sigN.impact, d.signals.impact, '')), h('td', null, pill(r.sigN.decoy, d.signals.decoy, '')),
          h('td', null, `${r.unseen}/${r.visible}`), h('td', null, r.actions),
          h('td', null, h('span', { class: 'badge ' + (r.tone === 'ok' ? 'path-final' : r.tone === 'bad' ? 'clue-b' : 'branch') }, r.profileLabel)),
          h('td', null, r.idleMin == null ? '—' : r.idleMin + ' min'),
          h('td', null, r.nudge ? h('div', null, h('div', { class: 'mut' }, r.nudge.text), r.nudge.sent ? h('span', { class: 'badge path-final' }, 'dica enviada') : h('button', { class: 'small', onclick: guard(async () => { await api('POST', '/api/admin/bulk', { userIds: [r.id], docId: r.nudge.hint, mode: 'allow' }); toast('Dica enviada a ' + r.username); }) }, 'Enviar dica')) : null))))
      )));
  };
  const load = () => api('GET', '/api/admin/live').then(draw).catch(() => {});
  load(); liveTimer = setInterval(() => { if (tab !== 'live') clearInterval(liveTimer); else load(); }, 8000);
  return box;
}

// ------------------------------------------------------------ admin: relatório da turma
let classData = null;
function adminClass() {
  const box = h('div', null, h('p', { class: 'mut' }, 'Carregando…'));
  api('GET', '/api/admin/class').then((d) => { classData = d; box.replaceChildren(classView(d)); }).catch(() => {});
  return box;
}
function barRow(label, pct, n, tone) {
  const bar = h('div', { class: 'bar' }); const fill = h('div', { class: 'fill ' + (tone || '') }); fill.style.width = Math.max(pct, pct ? 2 : 0) + '%'; bar.append(fill);
  return h('div', { class: 'brow' }, h('div', { class: 'blabel' }, label), bar, h('div', { class: 'bval' }, `${pct}% (${n})`));
}
function classView(d) {
  if (!d.n) return h('p', { class: 'mut' }, 'Sem equipes ativas.');
  const sm = d.summary; const stat = (k, v, tone) => h('div', { class: 'stat' }, h('div', { class: 'sv ' + (tone || '') }, v), h('div', { class: 'mut' }, k));
  const toneOf = { 'miner-only': 'bad', none: 'bad', 'miner-then-ransom': 'warn', 'ransom-first': 'ok', 'ransom-only': 'ok' };
  const csv = () => {
    const head = ['equipe', 'dia', 'perfil', 'dia_1a_acao_minerador', 'dia_1a_acao_ransomware', 'dias_entre_as_trilhas', 'caminho', 'nota', 'acoes', 'acoes_prejudiciais', 'pistas_abertas'];
    const q = (x) => '"' + String(x ?? '').replace(/"/g, '""') + '"';
    const lines = [head.join(',')].concat(d.rows.map((r) => [r.username, r.day, r.profileLabel, r.minerDay, r.ransomDay, r.delay, r.path, r.score, r.actions, r.bad, r.cluesOpened].map(q).join(',')));
    const a = h('a', { href: URL.createObjectURL(new Blob(['﻿' + lines.join('\n')], { type: 'text/csv' })), download: 'turma-atlantica.csv' }); document.body.append(a); a.click(); a.remove();
  };
  return h('div', { class: 'report' },
    h('div', { class: 'row noprint' }, h('button', { class: 'primary', onclick: () => window.print() }, 'Imprimir / salvar PDF'), h('button', { onclick: csv }, 'Exportar CSV'), h('button', { onclick: () => renderAdmin() }, 'Atualizar')),
    h('div', { class: 'card' }, h('h2', null, 'Turma: parou no minerador ou continuou?'), h('p', { class: 'mut' }, `${d.n} equipe(s) ativas. O exercício tem duas trilhas: o minerador (alerta barulhento) e o ransomware (sinais discretos). Esta visão mostra o que cada equipe fez diante delas.`),
      h('div', { class: 'stats' }, stat('pararam no minerador', sm.stoppedAtMiner + '%', sm.stoppedAtMiner ? 'bad' : 'ok'), stat('foram à ameaça real (sem parar no minerador)', sm.wentStraight + '%', 'ok'), stat('trataram o minerador e continuaram', sm.continued + '%', 'warn'), stat('sem contenção', sm.noneAtAll + '%', sm.noneAtAll ? 'bad' : ''),
        stat('nota média', sm.avgScore ?? '—'), stat('dia médio da 1ª ação contra o ransomware', sm.avgRansomDay ?? '—'), stat('encerraram o incidente', sm.closedEarly, sm.closedEarly ? 'bad' : ''))),
    h('div', { class: 'card' }, h('h3', null, 'Perfil de decisão'), d.profiles.map((p) => barRow(p.label, p.pct, p.n, toneOf[p.key]))),
    h('div', { class: 'card' }, h('h3', null, 'Caminho final'), d.paths.map((p) => barRow(p.label, p.pct, p.n))),
    h('div', { class: 'card' }, h('h3', null, 'Quando agiram contra o ransomware'), h('p', { class: 'mut' }, 'Quantas equipes já tinham feito pelo menos uma ação contra a ameaça real até cada dia (até o Dia 2 ainda dá para impedir o roubo de credenciais).'), d.windows.map((w) => barRow('até o Dia ' + w.day, w.pct, w.n, w.day <= 2 ? 'ok' : ''))),
    h('div', { class: 'card' }, h('h3', null, 'Pistas abertas pela turma'), h('p', { class: 'mut' }, 'Percentual de equipes que abriu cada material que apontava para o atacante real. Zero indica algo que ninguém viu.'), d.clues.map((c) => h('div', null, barRow(c.title, c.pct, c.n, c.n ? '' : 'bad'), h('div', { class: 'mut small-t cw' }, c.why)))),
    h('div', { class: 'card' }, h('h3', null, 'Por equipe'), h('table', null, h('tr', null, ['Equipe', 'Perfil', '1ª ação minerador', '1ª ação ransomware', 'Caminho', 'Nota', 'Pistas', ''].map((x) => h('th', null, x))),
      d.rows.map((r) => h('tr', null, h('td', null, h('b', null, r.username)), h('td', { class: r.tone }, r.profileLabel), h('td', null, r.minerDay ? 'Dia ' + r.minerDay : '—'), h('td', null, r.ransomDay ? 'Dia ' + r.ransomDay : '—'), h('td', null, (r.path || '—') + (r.pathFinal ? '' : ' (prov.)')), h('td', null, r.score ?? '—'), h('td', null, r.cluesOpened + '/' + d.clues.length),
        h('td', { class: 'noprint' }, h('button', { class: 'small', onclick: () => { reportFor = r.id; renderAdmin(); } }, 'Relatório')))))));
}

// ------------------------------------------------------------ admin: ramificações
function adminBranches() {
  const B = adm.branches; const lab = Object.fromEntries(B.actions.map((a) => [a.id, a.label]));
  const docTitle = (id) => { const d = adm.docs.find((x) => x.id === id); return d ? d.title : id + ' (inexistente)'; };
  const cond = (c) => `${lab[c.a] || c.a}${c.t ? ` em "${c.t}"` : ''}${c.by ? ` até o Dia ${c.by}` : ''}`;
  const whenText = (w) => {
    const parts = [];
    if ((w.all || []).length) parts.push(['Todas: ', (w.all).map(cond).join('; ')]);
    if ((w.any || []).length) parts.push(['Pelo menos uma: ', (w.any).map(cond).join('; ')]);
    if ((w.none || []).length) parts.push(['Nenhuma destas: ', (w.none).map(cond).join('; ')]);
    return parts.length ? parts.map(([k, v]) => h('div', null, h('b', null, k), v)) : h('div', { class: 'mut' }, 'Qualquer equipe que não caiu em um caminho anterior.');
  };
  const effText = (r) => {
    const e = r.effect || {}; const o = [];
    if (e.allow && e.allow.length) o.push(h('div', null, h('b', { class: 'ok' }, 'Libera: '), e.allow.map(docTitle).join(' · ')));
    if (e.deny && e.deny.length) o.push(h('div', null, h('b', { class: 'bad' }, 'Oculta: '), e.deny.map(docTitle).join(' · ')));
    if (e.denyMatch) o.push(h('div', null, h('b', { class: 'bad' }, 'Oculta a partir do Dia ' + (e.denyMatch.minDay || 1) + ': '), 'evidências e prints do núcleo da história (substituídos pelas versões deste caminho)'));
    return o;
  };
  const editRule = (r) => {
    const t = h('textarea', { class: 'big' }); t.value = JSON.stringify(r, null, 2); t.style.minHeight = '420px'; t.style.fontFamily = 'ui-monospace,monospace';
    const close = modal('Editar regra (JSON)', h('div', null, h('p', { class: 'mut' }, 'Ações válidas: ' + B.actions.map((a) => a.id).join(', ') + '. Condições: { "a": ação, "t": "alvo1|alvo2", "by": dia }.'), t,
      h('div', { class: 'row' }, h('button', { class: 'primary', onclick: guard(async () => { let o; try { o = JSON.parse(t.value); } catch (e) { throw new Error('JSON inválido.'); } await api('PUT', '/api/admin/rules/' + r.id, o); close(); renderAdmin(); }) }, 'Salvar'))));
  };
  const players = adm.users.filter((u) => u.role !== 'admin');
  const terms = B.rules.filter((r) => r.terminal).sort((a, b) => a.priority - b.priority);
  const inter = B.rules.filter((r) => !r.terminal);
  const chip = (p) => !p ? h('span', { class: 'badge' }, 'sem dados') : h('span', { class: 'badge ' + (p.final ? 'path-final' : p.ready ? 'path-ready' : 'path-prov') }, (p.final ? '● ' : p.ready ? '◐ ' : '○ ') + p.title + (p.final ? '' : p.ready ? ' (pronto para aplicar)' : ' (provisório)'));
  const ruleCard = (r, i) => h('div', { class: 'card' }, h('div', { class: 'row' }, r.terminal && h('span', { class: 'badge' }, 'Caminho ' + (i + 1)), h('b', { class: 'grow' }, r.title), h('span', { class: 'mut' }, 'vale a partir do Dia ' + r.applyFrom),
    players.filter((u) => u.branch && u.branch.path && u.branch.path.id === r.id).map((u) => h('span', { class: 'badge' }, u.username)), h('button', { class: 'small', onclick: () => editRule(r) }, 'Editar')),
    h('p', null, r.summary), r.impact && h('p', { class: 'warn' }, 'Impacto: ' + r.impact), h('div', { class: 'cond' }, whenText(r.when || {})), h('div', { class: 'cond' }, effText(r)));
  const userCard = (u) => {
    const bs = u.branch; const selA = h('select', null, B.actions.map((a) => h('option', { value: a.id }, a.label))); const tgt = h('input', { placeholder: 'alvo (se houver)' });
    const dsel = h('select', null, [1, 2, 3, 4, 5].map((d) => h('option', { value: d, selected: d === Math.max(1, u.day) }, 'no Dia ' + d)));
    return h('div', { class: 'card' }, h('div', { class: 'row' }, h('b', null, u.username), h('span', { class: 'mut' }, 'Dia ' + u.day), chip(bs.path), h('span', { class: 'grow' }),
      h('button', { class: 'small', onclick: () => { reportFor = u.id; renderAdmin(); } }, 'Abrir relatório'),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: u.reportReleased, onchange: guard(async (e) => { await api('POST', `/api/admin/users/${u.id}/report`, { released: e.target.checked }); renderAdmin(); }) }), 'liberar ao jogador')),
      h('h4', null, 'Ações registradas'), bs.acts.length ? h('table', null, bs.acts.map((a) => h('tr', null, h('td', null, 'Dia ' + a.day), h('td', null, lab[a.action] || a.action), h('td', null, a.target || '—'), h('td', { class: 'mut' }, a.by === 'admin' ? 'registrada por você' : 'jogador'),
        h('td', null, h('button', { class: 'small danger', onclick: guard(async () => { await api('DELETE', '/api/admin/actions/' + a.id); renderAdmin(); }) }, 'Revogar'))))) : h('p', { class: 'mut' }, 'Nenhuma ação.'),
      h('div', { class: 'row' }, selA, tgt, dsel, h('button', { class: 'small', onclick: guard(async () => { await api('POST', `/api/admin/users/${u.id}/actions`, { action: selA.value, target: tgt.value, day: Number(dsel.value) }); renderAdmin(); }) }, 'Registrar em nome do usuário')),
      h('h4', null, 'Regras atingidas'), bs.items.filter((i) => i.matched || i.applied).length ? h('table', null, bs.items.filter((i) => i.matched || i.applied).map((i) => { const r = B.rules.find((x) => x.id === i.id);
        return h('tr', null, h('td', null, r.title, r.terminal && h('span', { class: 'badge' }, 'caminho')), h('td', { class: i.applied ? 'ok' : i.eligible ? 'warn' : 'mut' }, i.applied ? `aplicada (${i.appliedInfo.by === 'auto' ? 'auto' : 'manual'}) ${fmt(i.appliedInfo.at)}` : i.eligible ? 'pronta para aplicar' : 'aguardando o Dia ' + r.applyFrom),
          h('td', null, i.applied ? h('button', { class: 'small', onclick: guard(async () => { await api('POST', `/api/admin/users/${u.id}/branches/${i.id}`, { op: 'undo' }); renderAdmin(); }) }, 'Desfazer') : h('button', { class: 'small' + (i.eligible ? ' primary' : ''), onclick: guard(async () => { await api('POST', `/api/admin/users/${u.id}/branches/${i.id}`, { op: 'apply' }); renderAdmin(); }) }, 'Aplicar')));
      })) : h('p', { class: 'mut' }, 'Nenhuma regra atingida ainda.'));
  };
  const auto = h('input', { type: 'checkbox', checked: B.settings.auto, onchange: guard(async (e) => { await api('PUT', '/api/admin/branch-settings', { auto: e.target.checked }); renderAdmin(); }) });
  return h('div', null,
    h('div', { class: 'card' }, h('h2', null, 'Ramificações da história (só você vê esta aba)'),
      h('p', null, 'Os jogadores registram ações de resposta. Cada ação conta para o dia em que a equipe está e tem efeito ao fim da rodada: afeta o que acontece do dia seguinte em diante.'),
      h('ul', null, h('li', null, 'Até o Dia 2: o atacante ainda não roubou credenciais (isso acontece na madrugada do Dia 3).'), h('li', null, 'Até o Dia 3: ainda dá para evitar a destruição de backups e a GPO, mas a exfiltração já ocorreu.'), h('li', null, 'Até o Dia 4: só remover a GPO e o binário do SYSVOL impede a detonação de 07/11 03:00.')),
      h('label', { class: 'chk' }, auto, h('span', null, h('b', null, 'Aplicar automaticamente.'), ' Desligado: o sistema só sugere e você aplica caso a caso (bom para conduzir a sala ao vivo). Ligado: ao atingir o dia da regra, os materiais certos são liberados ou ocultados sozinhos.'))),
    h('h3', null, 'Quem está em qual caminho'), players.length ? h('div', { class: 'card' }, h('table', null, players.map((u) => h('tr', null, h('td', null, h('b', null, u.username)), h('td', null, 'Dia ' + u.day), h('td', null, chip(u.branch && u.branch.path)))))) : h('p', { class: 'mut' }, 'Sem jogadores.'),
    h('h3', null, 'Mapa de caminhos finais (vale o primeiro que a equipe atender)'), terms.map(ruleCard),
    h('h3', null, 'Consequências ao longo do caminho'), inter.map(ruleCard),
    h('h3', null, 'Por equipe'), players.length ? players.map(userCard) : h('p', { class: 'mut' }, 'Sem jogadores.'));
}

// ------------------------------------------------------------ admin
let liveTimer = null; let adm = null; let selected = new Set(); let tab = 'guide';
async function renderAdmin() {
  clearInterval(liveTimer);
  if (reportFor) return adminReport();
  adm = await api('GET', '/api/admin/state');
  const pend = adm.requests.filter((r) => r.status === 'pendente').length;
  const tabs = [['guide', 'Roteiro'], ['expected', 'Esperado'], ['conseq', 'Consequências'], ['live', 'Ao vivo'], ['users', 'Usuários'], ['docs', 'Documentos'], ['reqs', `Pedidos${pend ? ' (' + pend + ')' : ''}`], ['branches', 'Ramificações'], ['comms', 'Comunicação'], ['class', 'Turma'], ['subs', 'Respostas'], ['key', 'Gabarito']];
  const views = { expected: adminExpected, conseq: adminConseq, comms: adminComms, live: adminLive, guide: adminGuide, class: adminClass, branches: adminBranches, users: adminUsers, docs: adminDocs, reqs: adminReqs, subs: adminSubs, key: adminKey };
  shell(h('div', null, h('div', { class: 'tabs' }, tabs.map(([k, l]) => h('a', { href: '#', class: tab === k ? 'on' : '', onclick: (e) => { e.preventDefault(); tab = k; renderAdmin(); } }, l))), views[tab]()));
}
const dayOptions = (cur) => [0, 1, 2, 3, 4, 5].map((d) => h('option', { value: d, selected: d === cur }, d === 0 ? 'Nenhum' : 'Dia ' + d));
const docOptions = () => adm.docs.map((d) => h('option', { value: d.id }, `D${d.day} · ${d.title.slice(0, 70)}`));

function adminUsers() {
  const players = adm.users;
  const nu = { username: h('input', { placeholder: 'usuário' }), name: h('input', { placeholder: 'nome (opcional)' }), password: h('input', { placeholder: 'senha (vazio = gerar)' }), day: h('select', null, dayOptions(1)) };
  const bulkDay = h('select', null, dayOptions(1)); const bulkWave = h('select', null, waveOptions(9)); const bulkDoc = h('select', null, docOptions()); const bulkMode = h('select', null, h('option', { value: 'allow' }, 'Liberar'), h('option', { value: 'deny' }, 'Bloquear'), h('option', { value: 'inherit' }, 'Padrão (pelo dia)'));
  const sel = () => [...selected];
  const needSel = () => { if (!selected.size) throw new Error('Selecione ao menos um usuário.'); };
  return h('div', null,
    h('div', { class: 'card' }, h('h3', null, 'Ações em lote (usuários selecionados)'), h('div', { class: 'row' },
      h('span', null, 'Dia liberado:'), bulkDay, bulkWave, h('button', { onclick: guard(async () => { needSel(); await api('POST', '/api/admin/bulk', { userIds: sel(), day: Number(bulkDay.value), wave: Number(bulkWave.value) }); renderAdmin(); }) }, 'Aplicar dia'),
      h('span', { class: 'mut' }, '|'), bulkMode, bulkDoc, h('button', { onclick: guard(async () => { needSel(); await api('POST', '/api/admin/bulk', { userIds: sel(), docId: bulkDoc.value, mode: bulkMode.value }); renderAdmin(); }) }, 'Aplicar ao documento'))),
    h('div', { class: 'card' }, h('table', null,
      h('tr', null, h('th', null, h('input', { type: 'checkbox', onchange: (e) => { selected = e.target.checked ? new Set(players.filter((u) => u.role !== 'admin').map((u) => u.id)) : new Set(); renderAdmin(); } })), ['Usuário', 'Dia liberado', 'Exceções', 'Lidos', 'Ativo', ''].map((x) => h('th', null, x))),
      players.map((u) => h('tr', null,
        h('td', null, u.role === 'admin' ? '' : h('input', { type: 'checkbox', checked: selected.has(u.id), onchange: (e) => { e.target.checked ? selected.add(u.id) : selected.delete(u.id); } })),
        h('td', null, h('b', null, u.username), h('div', { class: 'mut' }, u.name + (u.role === 'admin' ? ' · admin' : ''))),
        h('td', null, u.role === 'admin' ? '—' : h('div', { class: 'row' }, h('select', { onchange: guard(async (e) => { await api('PATCH', '/api/admin/users/' + u.id, { day: Number(e.target.value) }); renderAdmin(); }) }, dayOptions(u.day)), h('select', { onchange: guard(async (e) => { await api('PATCH', '/api/admin/users/' + u.id, { wave: Number(e.target.value) }); renderAdmin(); }) }, waveOptions(u.wave)))),
        h('td', null, Object.keys(u.overrides).length || '—'), h('td', null, u.seenCount),
        h('td', null, h('input', { type: 'checkbox', checked: u.active, disabled: u.id === me.id, onchange: guard(async (e) => { await api('PATCH', '/api/admin/users/' + u.id, { active: e.target.checked }); renderAdmin(); }) })),
        h('td', null, h('div', { class: 'row' },
          u.role !== 'admin' && h('button', { class: 'small', onclick: () => userDocs(u) }, 'Documentos'),
          h('button', { class: 'small', onclick: guard(async () => { const r = await api('PATCH', '/api/admin/users/' + u.id, { resetPassword: true }); secretModal('Nova senha', u.username, r.password); }) }, 'Nova senha'),
          u.id !== me.id && h('button', { class: 'small danger', onclick: guard(async () => { if (confirm('Excluir ' + u.username + '?')) { await api('DELETE', '/api/admin/users/' + u.id); selected.delete(u.id); renderAdmin(); } }) }, 'Excluir')))))) ),
    h('div', { class: 'card' }, h('h3', null, 'Novo usuário'), h('div', { class: 'row' }, nu.username, nu.name, nu.password, nu.day,
      h('button', { class: 'primary', onclick: guard(async () => { const r = await api('POST', '/api/admin/users', { username: nu.username.value, name: nu.name.value, password: nu.password.value, day: Number(nu.day.value) }); secretModal('Usuário criado', r.username, r.password); renderAdmin(); }) }, 'Criar'))));
}
function userDocs(u) {
  const rows = adm.docs.map((d) => {
    const ov = u.overrides[d.id] || 'inherit';
    const eff = ov === 'deny' ? false : ov === 'allow' ? true : (!d.adminOnly && d.day <= u.day);
    const s = h('select', { onchange: guard(async (e) => { await api('POST', '/api/admin/bulk', { userIds: [u.id], docId: d.id, mode: e.target.value }); u.overrides = (await api('GET', '/api/admin/state')).users.find((x) => x.id === u.id).overrides; userDocs(u); }) },
      ['inherit', 'allow', 'deny'].map((m) => h('option', { value: m, selected: m === ov }, { inherit: 'Padrão (pelo dia)', allow: 'Liberado', deny: 'Bloqueado' }[m])));
    return h('tr', null, h('td', null, 'D' + d.day), h('td', null, d.title, h('div', { class: 'mut' }, d.source)), h('td', null, h('span', { class: 'badge ' + d.tag }, TAGS[d.tag] || d.tag)), h('td', { class: eff ? 'ok' : 'mut' }, eff ? 'visível' : 'oculto'), h('td', null, s));
  });
  modal(`Documentos de ${u.username} (dia ${u.day})`, h('table', null, h('tr', null, ['Dia', 'Documento', 'Tipo', 'Agora', 'Regra'].map((x) => h('th', null, x))), rows));
}
function adminDocs() {
  const asked = new Map(); adm.npc.ENTRIES.forEach((e) => { if (e.release && !asked.has(e.release)) asked.set(e.release, e); });
  const pn = Object.fromEntries(adm.npc.PEOPLE.map((p) => [p.id, p.name]));
  const label = (d) => d.adminOnly ? ['adminonly', 'só admin'] : d.branch ? ['branch', d.tag === 'hint' ? 'dica' : 'sob pedido / ramificação'] : [d.tag, TAGS[d.tag] || d.tag];
  const row = (d) => { const e = asked.get(d.id); const [cls, txt] = label(d);
    return h('tr', null, h('td', null, h('span', { class: 'badge ' + d.type }, TYPE[d.type])), h('td', null, h('span', { class: 'badge ' + cls }, txt)),
      h('td', null, d.title, h('div', { class: 'mut' }, d.source), e && h('div', { class: 'ask' }, `Se perguntarem: "${e.title}" (${pn[e.to]})`), d.tag === 'hint' && h('div', { class: 'ask' }, 'Envie se a equipe travar (ver Roteiro)')),
      h('td', null, h('div', { class: 'row' }, h('button', { class: 'small', onclick: guard(async () => { const x = await api('GET', '/api/admin/docs/' + d.id); modal(x.title, docView(x)); }) }, 'Ver'), h('button', { class: 'small', onclick: guard(async () => editDoc(await api('GET', '/api/admin/docs/' + d.id))) }, 'Editar'),
        h('button', { class: 'small danger', onclick: guard(async () => { if (confirm('Excluir "' + d.title + '"?')) { await api('DELETE', '/api/admin/docs/' + d.id); renderAdmin(); } }) }, 'Excluir')))); };
  const group = (title, list, note) => list.length ? h('div', { class: 'dgroup' }, h('h4', null, `${title} (${list.length})`), note && h('div', { class: 'mut' }, note), h('table', null, list.map(row))) : null;
  const cards = [1, 2, 3, 4, 5].map((day) => {
    const all = adm.docs.filter((d) => d.day === day);
    const ess = all.filter((d) => !d.branch && !d.adminOnly);
    const opt = all.filter((d) => d.branch && !d.adminOnly && (asked.has(d.id) || d.tag === 'hint'));
    const conseq = all.filter((d) => d.branch && !d.adminOnly && !opt.includes(d));
    const adminOnly = all.filter((d) => d.adminOnly);
    return h('details', { class: 'card', open: true }, h('summary', null, h('b', null, `Dia ${day}`), h('span', { class: 'mut' }, `  ${all.length} documento(s)`)),
      group('Essenciais · manhã (10:00)', ess.filter((d) => (d.wave || 1) === 1), 'Libere com "Liberar Dia ' + day + ' · onda 1" no Roteiro.'),
      group('Essenciais · tarde (18:00)', ess.filter((d) => (d.wave || 1) === 2), 'Libere com "Liberar Dia ' + day + ' · onda 2" no Roteiro.'),
      group('Optativo · caso perguntem', opt, 'Fica oculto. Libere em Pedidos quando a equipe pedir o assunto (ou envie a dica).'),
      group('Consequências e desfechos (liberados pelas Ramificações)', conseq, 'Saem sozinhos ou quando você aplica a regra. Não libere à mão.'),
      group('Só para você', adminOnly));
  });
  return h('div', null, h('div', { class: 'row' }, h('button', { class: 'primary', onclick: () => editDoc(null) }, 'Novo documento'), h('span', { class: 'mut' }, 'Rótulos (núcleo, pista, ruído) só aparecem para você.')), cards);
}
function editDoc(d) {
  const f = { id: h('input', { value: d ? d.id : '', disabled: !!d }), title: h('input', { value: d ? d.title : '' }), source: h('input', { value: d ? d.source : '' }), day: h('select', null, [1, 2, 3, 4, 5].map((x) => h('option', { value: x, selected: d && d.day === x }, 'Dia ' + x))),
    type: h('select', null, ['news', 'evidence', 'memo', 'social', 'image'].map((x) => h('option', { value: x, selected: d && d.type === x }, TYPE[x]))), tag: h('select', null, Object.keys(TAGS).filter((t) => t !== 'adminonly').map((x) => h('option', { value: x, selected: d && d.tag === x }, TAGS[x]))),
    admin: h('input', { type: 'checkbox', checked: d && d.adminOnly }), branch: h('input', { type: 'checkbox', checked: d && d.branch }), wave: h('select', null, [1, 2].map((w) => h('option', { value: w, selected: d && (d.wave || 1) === w }, w === 1 ? 'Onda 1 · 10:00' : 'Onda 2 · 18:00'))), body: h('textarea', { class: 'big' }) };
  f.body.value = d ? d.body : ''; f.body.style.minHeight = '300px'; f.body.style.fontFamily = 'ui-monospace,monospace';
  const close = modal(d ? 'Editar documento' : 'Novo documento', h('div', null, h('label', null, 'ID (único, ex.: d3-novo-log)'), f.id, h('label', null, 'Título'), f.title, h('label', null, 'Fonte (ex.: Splunk, Portal CiberRadar)'), f.source,
    h('div', { class: 'row' }, h('div', { class: 'grow' }, h('label', null, 'Dia'), f.day), h('div', { class: 'grow' }, h('label', null, 'Tipo'), f.type), h('div', { class: 'grow' }, h('label', null, 'Onda de liberação'), f.wave), h('div', { class: 'grow' }, h('label', null, 'Rótulo (só você vê)'), f.tag)),
    h('label', { class: 'chk' }, f.admin, 'Somente admin (só aparece se liberado manualmente a um usuário)'), h('label', { class: 'chk' }, f.branch, 'Liberado por ramificação (não aparece pelo dia; só quando uma regra ou você libera)'), h('label', null, 'Conteúdo (notícias/comunicados aceitam # título, ## subtítulo, - lista, **negrito**; evidências são texto puro; redes sociais: linhas "@handle | Nome | data | curtidas | rts" seguidas do texto, separadas por linha em branco; captura de tela: SVG)'), f.body,
    h('div', { class: 'row' }, h('button', { class: 'primary', onclick: guard(async () => {
      await api('POST', '/api/admin/docs', { id: f.id.value, title: f.title.value, source: f.source.value, day: Number(f.day.value), type: f.type.value, tag: f.tag.value, adminOnly: f.admin.checked, branch: f.branch.checked, wave: Number(f.wave.value), body: f.body.value }); close(); renderAdmin();
    }) }, 'Salvar'))));
}
function adminReqs() {
  const list = adm.requests;
  if (!list.length) return h('p', { class: 'mut' }, 'Nenhum pedido.');
  const pn = Object.fromEntries(adm.npc.PEOPLE.map((p) => [p.id, p.name]));
  const words = (t) => String(t).toLowerCase();
  return h('div', null, list.map((r) => {
    const rel = h('select', null, h('option', { value: '' }, '— não liberar documento —'), docOptions()); const ans = h('input', { placeholder: 'resposta ao jogador (opcional)', value: r.answer });
    const mine = adm.npc.ENTRIES.filter((e) => e.to === (r.to || 'logs'));
    const hits = mine.filter((e) => e.keys.some((k) => words(r.text).includes(k)));
    const sug = (hits.length ? hits : mine).map((e) => h('button', { class: 'small', title: e.answer, onclick: () => { ans.value = e.answer; rel.value = e.release || ''; } }, (e.day > 0 ? `D${e.day} · ` : '') + e.title));
    return h('div', { class: 'card' }, h('div', { class: 'row' }, h('b', null, r.username), h('span', { class: 'badge' }, '→ ' + (pn[r.to || 'logs'] || r.to)), h('span', { class: 'mut' }, fmt(r.at)), h('span', { class: 'badge' }, r.status)), h('p', null, r.text),
      sug.length ? h('div', null, h('div', { class: 'mut' }, hits.length ? 'Respostas prontas que combinam com o pedido (clique para preencher):' : 'Nenhuma bate com as palavras do pedido. Respostas prontas dessa pessoa:'), h('div', { class: 'row' }, sug)) : null,
      h('div', { class: 'row' }, rel, ans, h('button', { class: 'primary small', onclick: guard(async () => { await api('POST', '/api/admin/requests/' + r.id, { status: 'atendido', answer: ans.value, releaseDocId: rel.value }); renderAdmin(); }) }, 'Atender'),
        h('button', { class: 'small danger', onclick: guard(async () => { await api('POST', '/api/admin/requests/' + r.id, { status: 'negado', answer: ans.value }); renderAdmin(); }) }, 'Negar')));
  }));
}
function adminSubs() {
  if (!adm.submissions.length) return h('p', { class: 'mut' }, 'Nenhuma resposta enviada.');
  const labels = Object.fromEntries(adm.form.containment.map((c) => [c.id, c.label]));
  return h('div', null, adm.submissions.map((s) => h('div', { class: 'card' },
    h('div', { class: 'row' }, h('b', null, s.username), h('span', { class: 'mut' }, `${fmt(s.at)} · dia ${s.dayAtSubmit}`), h('span', { class: s.score >= 70 ? 'ok' : s.score >= 40 ? 'warn' : 'bad' }, `${s.score}/100`), h('span', { class: 'grow' }),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', checked: s.revealed, onchange: guard(async (e) => { await api('POST', '/api/admin/submissions/' + s.id, { revealed: e.target.checked }); renderAdmin(); }) }), 'nota visível ao jogador')),
    h('table', null, s.detail.map((d) => h('tr', null, h('td', { class: d.ok ? 'ok' : d.points < 0 ? 'bad' : 'mut' }, d.ok ? '✔' : d.points < 0 ? '✖' : '–'), h('td', null, d.label), h('td', null, `${d.points}/${d.max}`)))),
    h('details', null, h('summary', { class: 'mut' }, 'Respostas enviadas'), h('pre', { class: 'log' }, adm.form.fields.map((f) => `${f.label}: ${s.answers[f.id] || ''}`).join('\n') + '\n\nContenção: ' + (s.answers.containment || []).map((c) => labels[c]).join('; ') + '\n\nJustificativa: ' + (s.answers.notes || ''))))));
}
function adminKey() {
  const f = adm.form;
  return h('div', null, h('div', { class: 'card' }, h('h3', null, 'Gabarito da resposta final'), h('table', null, h('tr', null, ['Campo', 'Resposta esperada', 'Pontos'].map((x) => h('th', null, x))), f.fields.map((x) => h('tr', null, h('td', null, x.label), h('td', null, x.answer.join(' / ')), h('td', null, x.weight))))),
    h('div', { class: 'card' }, h('h3', null, 'Contenção'), h('table', null, f.containment.map((c) => h('tr', null, h('td', { class: c.weight > 0 ? 'ok' : 'bad' }, c.weight > 0 ? 'correta' : 'errada'), h('td', null, c.label), h('td', null, c.weight))))),
    h('div', { class: 'card' }, h('h3', null, 'Linha do tempo real'), h('p', null, 'Está no documento "Debrief e linha do tempo real" (Dia 5, só admin). ', h('button', { class: 'small', onclick: guard(async () => { const x = await api('GET', '/api/admin/docs/d5-debrief'); modal(x.title, docView(x)); }) }, 'Abrir'))));
}

// ------------------------------------------------------------ boot
async function boot() {
  try { if (!me) me = await api('GET', '/api/me'); } catch (e) { return renderLogin(); }
  try { await (me.role === 'admin' ? renderAdmin() : renderPlayer()); } catch (e) { if (e.message !== 'sessão') toast(e.message); }
}
window.addEventListener('hashchange', () => { if (me && me.role !== 'admin') boot(); });
boot();
