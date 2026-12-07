'use strict';
const fs = require('fs');
const path = require('path');
const { docs: logDocs } = require('./logs');
const { docs: shotDocs } = require('./shots');

function parseMd(file) {
  const src = fs.readFileSync(file, 'utf8');
  const m = src.match(/^---\n([\s\S]*?)\n---\n([\s\S]*)$/);
  if (!m) throw new Error('front matter ausente: ' + file);
  const meta = {};
  m[1].split('\n').forEach((l) => { const i = l.indexOf(':'); if (i > 0) meta[l.slice(0, i).trim()] = l.slice(i + 1).trim(); });
  return { id: meta.id, day: Number(meta.day), type: meta.type, source: meta.source, title: meta.title, tag: meta.tag || 'context', adminOnly: meta.adminOnly === 'true', branch: meta.branch === 'true', body: m[2].trim() + '\n' };
}

function buildDocs() {
  const dir = path.join(__dirname, 'docs');
  const md = fs.readdirSync(dir).filter((f) => f.endsWith('.md')).map((f) => parseMd(path.join(dir, f)));
  const ev = logDocs.map((d) => ({ id: d.id, day: d.day, type: 'evidence', source: d.source, title: d.title, tag: d.tag, adminOnly: false, branch: false, body: d.build() }));
  return md.concat(ev, shotDocs).sort((a, b) => a.day - b.day || a.id.localeCompare(b.id));
}

// Gabarito e formulário da resposta final
const FORM = {
  fields: [
    { id: 'actorIp', label: 'IP de origem do atacante mais perigoso (ransomware)', weight: 20, answer: ['198.51.100.77'] },
    { id: 'vector', label: 'Vetor de entrada (CVE e produto)', weight: 15, answer: ['2023-4966'] },
    { id: 'entryAccount', label: 'Conta usada no acesso inicial', weight: 10, answer: ['jsilva'] },
    { id: 'pivot', label: 'Host de pivô interno', weight: 10, answer: ['wks-log-0231'] },
    { id: 'minerHost', label: 'Host do minerador (atacante secundário)', weight: 5, answer: ['jenkins-ci01'] },
    { id: 'exfilDest', label: 'Destino da exfiltração', weight: 10, answer: ['198.51.100.200'] },
    { id: 'deadline', label: 'Quando está programada a detonação (data e hora)?', weight: 5, answer: ['03:00'] },
  ],
  containment: [
    { id: 'isolate_pivot', label: 'Isolar (Network Contain) a estação wks-log-0231 e remover o AnyDesk', weight: 4 },
    { id: 'disable_accounts', label: 'Desabilitar jsilva, adm.rcosta e svc_backup e redefinir senhas', weight: 4 },
    { id: 'kill_vpn_patch', label: 'Encerrar todas as sessões do NetScaler e aplicar o patch da CVE-2023-4966', weight: 4 },
    { id: 'remove_gpo', label: 'Remover a GPO "Windows Update Policy" e o upd.exe do SYSVOL', weight: 4 },
    { id: 'block_iocs', label: 'Bloquear 198.51.100.77, 198.51.100.200 e 192.0.2.45 no firewall e no Falcon', weight: 3 },
    { id: 'protect_backups', label: 'Proteger os backups (cópia imutável, trocar credenciais do Veeam, patch da CVE-2023-27532)', weight: 3 },
    { id: 'reset_krbtgt', label: 'Resetar a krbtgt duas vezes e rotacionar contas de serviço', weight: 3 },
    { id: 'shutdown_all', label: 'Desligar todos os servidores e a VPN até o fim da investigação', weight: -5 },
    { id: 'only_miner', label: 'Reinstalar apenas o jenkins-ci01 e encerrar o incidente', weight: -5 },
    { id: 'pay_ransom', label: 'Negociar e pagar o resgate assim que houver contato', weight: -5 },
  ],
};

module.exports = { buildDocs, FORM };
