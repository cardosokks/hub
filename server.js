// Muse Control Hub — Node.js puro, sem dependências.
// /chat  -> você envia pedidos e recebe as respostas do Muse
// /muse  -> painel do Muse: status da fila, pedido atual, campo de resposta
// API    -> o Muse lê a fila e envia a resposta por HTTP (instantâneo, sem digitar)
//
// Variáveis de ambiente:
//   PORT       porta do servidor (padrão 3000)
//   HUB_TOKEN  se definido, exige esse token na API e nas páginas (recomendado na VPS)
//   DATA_FILE  arquivo JSON de persistência (padrão ./data.json; no Coolify use /data/data.json)

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '3000', 10);
const HUB_TOKEN = process.env.HUB_TOKEN || '';
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');

// ---------- estado ----------
let state = { tasks: [], messages: [], settings: {} };
try {
  if (fs.existsSync(DATA_FILE)) state = { ...state, ...JSON.parse(fs.readFileSync(DATA_FILE, 'utf8')) };
} catch (e) { console.error('Não consegui ler', DATA_FILE, e.message); }
state.settings = state.settings || {};
if (!state.settings.sessionDays) state.settings.sessionDays = 7;
if (!state.settings.sessionVersion) state.settings.sessionVersion = 1;

function save() {
  try {
    fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
    fs.writeFileSync(DATA_FILE, JSON.stringify(state, null, 2));
  } catch (e) { console.error('Erro ao salvar:', e.message); }
}

function currentTask() { return state.tasks.find(t => t.status === 'pendente') || null; }
function queueStatus() { return currentTask() ? 'NOVA_TAREFA_DISPONIVEL' : 'AGUARDANDO_PEDIDO'; }
function snapshot() {
  const t = currentTask();
  return {
    status: queueStatus(),
    task: t ? { id: t.id, text: t.text, createdAt: t.createdAt, source: t.source || 'chat', phone: t.phone || null, pushName: t.pushName || '', sessionId: t.sessionId || null, sessionName: t.sessionName || '', sessionPrompt: t.sessionPrompt || '' } : null,
    pending: state.tasks.filter(x => x.status === 'pendente').length,
    messages: state.messages.slice(-100),
  };
}

// ---------- tempo real (SSE) ----------
const sseClients = new Set();
function broadcast() {
  const data = `data: ${JSON.stringify(snapshot())}\n\n`;
  for (const res of sseClients) { try { res.write(data); } catch (_) {} }
}

// ---------- utilidades ----------
function esc(s) {
  return String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function sendJson(res, code, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(body) });
  res.end(body);
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let buf = '';
    req.on('data', c => { buf += c; if (buf.length > 1e6) req.destroy(); });
    req.on('end', () => {
      if (!buf) return resolve({});
      try { resolve(JSON.parse(buf)); }
      catch (_) {
        const params = new URLSearchParams(buf);
        resolve(Object.fromEntries(params.entries()));
      }
    });
    req.on('error', reject);
  });
}
// ---------- autenticação ----------
// Dois acessos separados:
//  - API do Muse: header Authorization: Bearer <HUB_TOKEN> (nunca vai na URL)
//  - Navegador: tela /login com senha + cookie de sessão HttpOnly assinado.
// A senha inicial do login é o próprio HUB_TOKEN; dá pra trocar em /settings
// (fica guardada com hash scrypt no data.json, nunca em texto puro).
const SESSION_SECRET = crypto.createHash('sha256')
  .update('hub-session:' + (process.env.SESSION_SECRET || HUB_TOKEN || 'dev')).digest();

function timingSafeEqualStr(a, b) {
  const ba = Buffer.from(String(a)); const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) { crypto.timingSafeEqual(ba, ba); return false; }
  return crypto.timingSafeEqual(ba, bb);
}
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${hash}`;
}
function verifyPassword(password) {
  const stored = state.settings.passwordHash;
  if (!stored) return !!HUB_TOKEN && timingSafeEqualStr(password, HUB_TOKEN);
  const [, salt, hash] = stored.split('$');
  const candidate = crypto.scryptSync(password, salt, 64);
  return crypto.timingSafeEqual(candidate, Buffer.from(hash, 'hex'));
}
function signSession(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  return `${body}.${sig}`;
}
function sessionCookieValue() {
  const days = state.settings.sessionDays || 7;
  return signSession({ exp: Date.now() + days * 864e5, v: state.settings.sessionVersion });
}
function parseCookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function hasValidSession(req) {
  const raw = parseCookies(req).hub_session;
  if (!raw) return false;
  const [body, sig] = raw.split('.');
  if (!body || !sig) return false;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(body).digest('base64url');
  if (!timingSafeEqualStr(sig, expected)) return false;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString());
    return payload.exp > Date.now() && payload.v === state.settings.sessionVersion;
  } catch (_) { return false; }
}
function setSessionCookie(req, res) {
  const days = state.settings.sessionDays || 7;
  const secure = req.headers['x-forwarded-proto'] === 'https' || req.socket.encrypted;
  res.setHeader('Set-Cookie',
    `hub_session=${sessionCookieValue()}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${days * 86400}${secure ? '; Secure' : ''}`);
}
function clearSessionCookie(res) {
  res.setHeader('Set-Cookie', 'hub_session=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0');
}
function bearerOk(req) {
  if (!HUB_TOKEN) return false;
  const header = req.headers['authorization'] || '';
  const token = header.replace(/^Bearer\s+/i, '') || req.headers['x-hub-token'] || '';
  return !!token && timingSafeEqualStr(token, HUB_TOKEN);
}
function authorized(req) {
  if (!HUB_TOKEN && !state.settings.passwordHash) return true; // modo dev local sem senha
  return bearerOk(req) || hasValidSession(req);
}

// Proteção contra brute-force no login: 5 erros em 15 min por IP trava 15 min,
// com atraso progressivo a cada erro. Tentativas ficam só na memória.
const loginAttempts = new Map();
function clientIp(req) {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.socket.remoteAddress || 'unknown';
}
function loginLockedFor(ip) {
  const rec = loginAttempts.get(ip);
  if (!rec) return 0;
  if (rec.lockedUntil && rec.lockedUntil > Date.now()) return Math.ceil((rec.lockedUntil - Date.now()) / 1000);
  return 0;
}
function registerLoginFailure(ip) {
  const now = Date.now();
  const rec = loginAttempts.get(ip) || { fails: [], lockedUntil: 0 };
  rec.fails = rec.fails.filter(t => now - t < 15 * 60 * 1000);
  rec.fails.push(now);
  if (rec.fails.length >= 5) { rec.lockedUntil = now + 15 * 60 * 1000; rec.fails = []; }
  loginAttempts.set(ip, rec);
  return rec.fails.length;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ---------- Evolution API (credenciais pelo menu Configurações) ----------
// URL, instância e apikey são cadastradas em /settings e ficam no data.json
// do volume, nunca em variável do container. A apikey é guardada criptografada
// (AES-256-GCM, chave derivada do HUB_TOKEN/SESSION_SECRET) e nunca é
// devolvida pra tela depois de salva.
// Várias sessões: cada credencial da Evolution é uma sessão separada, com
// nome, webhook próprio e um prompt que o Muse segue ao responder as
// mensagens daquela sessão. Migra a configuração única antiga (v1.3) para
// a primeira sessão automaticamente.
state.settings.evolutions = state.settings.evolutions || [];
if (state.settings.evolution && state.settings.evolution.url && !state.settings.evolutions.length) {
  state.settings.evolutions.push({ id: 'sessao-1', name: 'Sessão principal', prompt: '', enabled: true, ...state.settings.evolution });
}
delete state.settings.evolution;
const evoSessions = () => state.settings.evolutions;
const evoSession = id => evoSessions().find(x => x.id === id) || null;
function newSessionId() {
  let id;
  do { id = 'sessao-' + crypto.randomBytes(3).toString('hex'); } while (evoSession(id));
  return id;
}
const ENC_KEY = crypto.createHash('sha256')
  .update('hub-enc:' + (process.env.SESSION_SECRET || HUB_TOKEN || 'dev')).digest();
function encryptSecret(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  const enc = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), enc.toString('base64url')].join('$');
}
function decryptSecret(stored) {
  try {
    const [, iv, tag, enc] = String(stored).split('$');
    const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(iv, 'base64url'));
    decipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([decipher.update(Buffer.from(enc, 'base64url')), decipher.final()]).toString('utf8');
  } catch (_) { return ''; }
}
function evoConfigured(session) {
  return !!(session && session.url && session.instance && session.apiKeyEnc);
}
function evoWebhookSecret(session) {
  if (!session.webhookSecret) { session.webhookSecret = crypto.randomBytes(24).toString('hex'); save(); }
  return session.webhookSecret;
}
async function evoRequest(session, method, pathSuffix, payload) {
  const base = String(session.url || '').replace(/\/+$/, '');
  const res = await fetch(base + pathSuffix, {
    method,
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      apikey: decryptSecret(session.apiKeyEnc),
      // Cloudflare na frente da Evolution bloqueia User-Agent de biblioteca
      // (HTTP 403 error 1010); User-Agent de navegador passa.
      'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36',
    },
    body: payload ? JSON.stringify(payload) : undefined,
    signal: AbortSignal.timeout(20000),
  });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch (_) { data = { raw: text.slice(0, 300) }; }
  return { status: res.status, data };
}
async function evoSendText(session, number, text) {
  const digits = String(number).replace(/\D/g, '');
  return evoRequest(session, 'POST', `/message/sendText/${encodeURIComponent(session.instance)}`, {
    number: digits, text, delay: 800, linkPreview: false,
  });
}
function normalizePhone(raw) {
  let digits = String(raw || '').replace(/\D/g, '');
  if (digits.length === 10 || digits.length === 11) digits = '55' + digits;
  return digits;
}
// Extrai texto e remetente de um evento MESSAGES_UPSERT da Evolution,
// tolerando LID (remoteJidAlt/participantAlt) como no Agenda Barbearia.
function parseEvolutionMessage(body, session) {
  const data = body && body.data ? body.data : body;
  if (!data || !data.key) return null;
  if (data.key.fromMe) return null;
  const jid = data.key.remoteJidAlt || data.key.participantAlt || data.key.remoteJid || '';
  if (String(jid).endsWith('@g.us') && !(session && session.allowGroups)) return null;
  const phone = normalizePhone(String(jid).split('@')[0]);
  const msg = data.message || {};
  const text = msg.conversation
    || (msg.extendedTextMessage && msg.extendedTextMessage.text)
    || (msg.imageMessage && msg.imageMessage.caption)
    || (msg.videoMessage && msg.videoMessage.caption)
    || '';
  if (!phone || !String(text).trim()) return null;
  return { phone, text: String(text).trim(), pushName: data.pushName || '' };
}

// ---------- páginas ----------
const CSS = `
  *{box-sizing:border-box} html,body{height:100%}
  body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#0f1115;color:#e8eaf0}
  .wrap{max-width:820px;margin:0 auto;padding:16px 14px 24px;display:flex;flex-direction:column;min-height:100dvh}
  .topbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin-bottom:12px}
  h1{font-size:22px;margin:0} .sub{color:#9aa3b2;font-size:13px;margin-top:2px}
  .pill{display:inline-flex;align-items:center;gap:8px;background:#171b22;border:1px solid #262c38;border-radius:999px;padding:7px 12px;font-size:13px;font-weight:600;white-space:nowrap}
  .dot{width:9px;height:9px;border-radius:50%;background:#facc15;flex:none}
  .dot.ready{background:#4ade80;box-shadow:0 0 0 4px rgba(74,222,128,.15)}
  .dot.offline{background:#f87171}
  .card{background:#171b22;border:1px solid #262c38;border-radius:14px;padding:14px;margin-bottom:12px}
  .label{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#9aa3b2;margin-bottom:6px}
  .status{font-weight:700;font-size:17px} .status.ready{color:#4ade80} .status.waiting{color:#facc15}
  .task{white-space:pre-wrap;word-break:break-word;font-size:16px;line-height:1.5}
  textarea{width:100%;min-height:52px;max-height:180px;resize:none;background:#0f1115;color:#e8eaf0;border:1px solid #2b3342;border-radius:12px;padding:12px;font-size:16px;font-family:inherit;line-height:1.45}
  textarea:focus{outline:2px solid #6d5cff;outline-offset:1px;border-color:transparent}
  button{background:#6d5cff;color:#fff;border:0;border-radius:12px;padding:12px 20px;font-size:15px;font-weight:600;cursor:pointer;flex:none}
  button:hover{background:#5a4be0} button:disabled{opacity:.5;cursor:default}
  .msg{max-width:86%;padding:10px 12px;border-radius:14px;margin-bottom:8px;white-space:pre-wrap;word-break:break-word;line-height:1.5;font-size:15px}
  .msg.user{background:#1d2a45;align-self:flex-end;border-bottom-right-radius:4px}
  .msg.muse{background:#1c2b21;align-self:flex-start;border-bottom-left-radius:4px}
  .who{font-size:11px;letter-spacing:.08em;text-transform:uppercase;color:#9aa3b2;margin-bottom:4px}
  .time{font-size:11px;color:#6b7484;margin-top:4px}
  #messages{display:flex;flex-direction:column;overflow-y:auto;flex:1;min-height:220px;padding:4px 2px;scroll-behavior:smooth}
  .chatcard{display:flex;flex-direction:column;flex:1;min-height:0}
  .composer{position:sticky;bottom:0;background:#0f1115;padding:10px 0 4px;display:flex;gap:10px;align-items:flex-end}
  .composer textarea{flex:1}
  .hint{color:#6b7484;font-size:12px;margin-top:6px}
  .working{display:none;align-items:center;gap:8px;color:#9aa3b2;font-size:14px;padding:8px 2px}
  .working.on{display:flex}
  .working .pulse{width:9px;height:9px;border-radius:50%;background:#4ade80;animation:pulse 1.1s ease-in-out infinite}
  @keyframes pulse{0%,100%{opacity:.35;transform:scale(.85)}50%{opacity:1;transform:scale(1.15)}}
  a{color:#8ab4ff}
  .menu{display:flex;gap:14px;align-items:center;font-size:14px}
  .menu a{text-decoration:none;color:#9aa3b2} .menu a:hover{color:#e8eaf0}
  .loginwrap{max-width:400px;margin:12dvh auto 0;padding:0 14px}
  .field{margin-bottom:12px} .field label{display:block;font-size:13px;color:#9aa3b2;margin-bottom:6px}
  .field input,.field select{width:100%;background:#0f1115;color:#e8eaf0;border:1px solid #2b3342;border-radius:12px;padding:12px;font-size:16px;font-family:inherit}
  .field input:focus,.field select:focus{outline:2px solid #6d5cff;outline-offset:1px;border-color:transparent}
  .error{background:#3a1d22;border:1px solid #6e2b35;color:#fca5a5;border-radius:10px;padding:10px 12px;font-size:14px;margin-bottom:12px}
  .okmsg{background:#1c2b21;border:1px solid #2f5138;color:#86efac;border-radius:10px;padding:10px 12px;font-size:14px;margin-bottom:12px}
  .danger{background:#7f1d1d} .danger:hover{background:#991b1b}
  .row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
  @media (max-width:560px){
    .wrap{padding:12px 10px 16px} h1{font-size:20px} .msg{max-width:94%}
    .composer button{padding:12px 14px} .pill{font-size:12px}
  }
`;

function page(title, bodyHtml, script) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head>
<body><div class="wrap">${bodyHtml}</div><script>${script}</script></body></html>`;
}

const CLIENT_JS = `
  const qs = '';
  function fmtTime(iso){ try{ return new Date(iso).toLocaleString('pt-BR'); }catch(e){ return iso; } }
  function escHtml(s){ return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c])); }
  let lastSignature = '';
  function renderMessages(el, messages){
    const nearBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 140;
    el.innerHTML = messages.length ? messages.map(m =>
      '<div class="msg ' + m.from + '"><div class="who">' + (m.from === 'user' ? 'Você' : 'Muse') + (m.sessionName ? ' · ' + escHtml(m.sessionName) : '') + '</div>' +
      escHtml(m.text) +
      '<div class="time">' + fmtTime(m.at) + '</div></div>').join('')
      : '<div class="hint">Nenhuma mensagem ainda. Manda o primeiro pedido aqui embaixo.</div>';
    if (nearBottom) el.scrollTop = el.scrollHeight;
  }
  function autoGrow(ta){
    ta.style.height = 'auto';
    ta.style.height = Math.min(ta.scrollHeight, 180) + 'px';
  }
  function connect(onState){
    let stopped = false;
    function apply(s){
      const signature = JSON.stringify(s);
      if (signature === lastSignature) return;
      lastSignature = signature;
      onState(s);
    }
    async function poll(){
      try {
        const r = await fetch('/api/queue' + qs, { cache: 'no-store' });
        if (r.ok) apply(await r.json());
      } catch(_){}
    }
    // SSE para tempo real + polling de 2s como rede de segurança:
    // proxies (Cloudflare/Traefik) às vezes seguram o SSE, e aí a tela
    // ficava congelada até atualizar manualmente. O polling garante
    // atualização em no máximo ~2 segundos em qualquer cenário.
    function openEvents(){
      if (stopped) return;
      const es = new EventSource('/api/events' + qs);
      es.onmessage = e => { try{ apply(JSON.parse(e.data)); }catch(_){} };
      es.onerror = () => { es.close(); setTimeout(openEvents, 3000); };
    }
    openEvents();
    poll();
    setInterval(poll, 2000);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) poll(); });
    window.addEventListener('focus', poll);
    window.addEventListener('online', poll);
  }
  function wireComposer(ta, btn, send){
    ta.addEventListener('input', () => autoGrow(ta));
    ta.addEventListener('keydown', e => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); btn.click(); }
    });
    btn.onclick = async () => {
      const text = ta.value.trim(); if (!text || btn.disabled) return;
      btn.disabled = true;
      try {
        await send(text);
        ta.value = ''; autoGrow(ta); ta.focus();
      } finally { btn.disabled = false; }
    };
    autoGrow(ta);
  }
`;

function chatPage() {
  return page('Chat — Muse Control Hub', `
    <div class="topbar">
      <div><h1>Chat</h1><div class="sub">Envie um pedido pro Muse e receba a resposta aqui. <a href="/muse">Painel do Muse</a> · <a href="/settings">Configurações</a> · <a href="/logout">Sair</a></div></div>
      <div class="pill"><span class="dot" id="statusDot"></span><span id="queueStatus">conectando…</span></div>
    </div>
    <div class="card chatcard"><div class="label">Conversa</div><div id="messages"></div>
      <div class="working" id="working"><span class="pulse"></span><span id="workingText">Muse está trabalhando no seu pedido…</span></div>
    </div>
    <div class="composer">
      <textarea id="taskText" rows="1" placeholder="Escreva o pedido para o Muse executar…"></textarea>
      <button id="sendTaskBtn">Enviar</button>
    </div>
    <div class="hint">Enter envia · Shift+Enter quebra linha · a tela atualiza sozinha</div>`, CLIENT_JS + `
    const statusEl = document.getElementById('queueStatus');
    const dotEl = document.getElementById('statusDot');
    const msgsEl = document.getElementById('messages');
    const workingEl = document.getElementById('working');
    const workingText = document.getElementById('workingText');
    connect(s => {
      const ready = s.status === 'NOVA_TAREFA_DISPONIVEL';
      statusEl.textContent = ready
        ? 'Pedido na fila' + (s.pending > 1 ? ' (' + s.pending + ')' : '')
        : 'Aguardando pedido';
      dotEl.className = 'dot' + (ready ? ' ready' : '');
      workingEl.className = 'working' + (ready ? ' on' : '');
      if (ready) workingText.textContent = s.pending > 1
        ? 'Muse está trabalhando… (' + s.pending + ' pedidos na fila)'
        : 'Muse está trabalhando no seu pedido…';
      renderMessages(msgsEl, s.messages);
      if (ready) msgsEl.scrollTop = msgsEl.scrollHeight;
    });
    wireComposer(document.getElementById('taskText'), document.getElementById('sendTaskBtn'), async text => {
      await fetch('/api/tasks' + qs, { method:'POST', headers:{'Content-Type':'application/json','X-Hub-Client':'1'}, body: JSON.stringify({ text }) });
    });
  `);
}

function musePage() {
  return page('Painel do Muse — /muse', `
    <div class="topbar">
      <div><h1>Painel do Muse</h1><div class="sub">Onde o Muse lê o pedido e envia a resposta. <a href="/chat">Chat</a> · <a href="/settings">Configurações</a> · <a href="/logout">Sair</a></div></div>
      <div class="pill"><span class="dot" id="statusDot"></span><span id="queueStatus">conectando…</span></div>
    </div>
    <div class="card"><div class="label">Pedido Atual para o Muse Executar</div><div class="task" id="currentTask">Nenhum pedido pendente no momento.</div></div>
    <div class="card"><div class="label">Resposta do Muse</div>
      <textarea id="replyText" rows="3" placeholder="Cole a resposta completa aqui…"></textarea>
      <div style="margin-top:10px"><button id="sendReplyBtn">Enviar Resposta do Muse</button></div>
    </div>
    <div class="card chatcard"><div class="label">Conversa</div><div id="messages"></div></div>`, CLIENT_JS + `
    const statusEl = document.getElementById('queueStatus');
    const dotEl = document.getElementById('statusDot');
    const taskEl = document.getElementById('currentTask');
    const msgsEl = document.getElementById('messages');
    let currentId = null;
    connect(s => {
      const ready = s.status === 'NOVA_TAREFA_DISPONIVEL';
      statusEl.textContent = s.status + (s.pending > 1 ? ' (' + s.pending + ' na fila)' : '');
      dotEl.className = 'dot' + (ready ? ' ready' : '');
      taskEl.textContent = s.task ? s.task.text : 'Nenhum pedido pendente no momento.';
      currentId = s.task ? s.task.id : null;
      renderMessages(msgsEl, s.messages);
    });
    wireComposer(document.getElementById('replyText'), document.getElementById('sendReplyBtn'), async text => {
      await fetch('/api/reply' + qs, { method:'POST', headers:{'Content-Type':'application/json','X-Hub-Client':'1'},
        body: JSON.stringify({ text, taskId: currentId }) });
    });
  `);
}

function loginPage(error) {
  return page('Entrar — Muse Control Hub', `
    <div class="loginwrap">
      <h1 style="margin-bottom:4px">Muse Control Hub</h1>
      <div class="sub" style="margin-bottom:18px">Entre com sua senha para acessar o chat e o painel.</div>
      ${error ? `<div class="error">${esc(error)}</div>` : ''}
      <div class="card">
        <form method="POST" action="/login">
          <div class="field"><label for="password">Senha</label>
            <input id="password" name="password" type="password" autocomplete="current-password" required autofocus></div>
          <button type="submit" style="width:100%">Entrar</button>
        </form>
      </div>
      <div class="hint">A senha inicial é o token do Hub. Depois de entrar, você pode trocar em Configurações.</div>
    </div>`, '');
}

function settingsPage(message, host) {
  const days = state.settings.sessionDays || 7;
  const sel = d => (days === d ? ' selected' : '');
  const chk = v => (v ? ' checked' : '');
  const sessionCard = (ev, isNew) => `
    <div class="card"><div class="label">${isNew ? 'Nova sessão Evolution' : 'Sessão: ' + esc(ev.name || ev.instance || ev.id)}</div>
      <form method="POST" action="/settings/evolution">
        <input type="hidden" name="id" value="${isNew ? '' : esc(ev.id)}">
        <div class="field"><label>Nome da sessão</label>
          <input name="name" type="text" placeholder="Ex.: Barbearia, Clínica, Loja" value="${esc(ev.name || '')}" required></div>
        <div class="field"><label>URL da Evolution</label>
          <input name="url" type="url" placeholder="https://evo.seudominio.com.br" value="${esc(ev.url || '')}" required></div>
        <div class="field"><label>Nome da instância</label>
          <input name="instance" type="text" placeholder="real-premise" value="${esc(ev.instance || '')}" required></div>
        <div class="field"><label>API key da instância ${ev.apiKeyEnc ? '(já cadastrada — deixe vazio para manter)' : ''}</label>
          <input name="apiKey" type="password" autocomplete="off" placeholder="${ev.apiKeyEnc ? '••••••••••••' : 'cole a apikey da instância'}"></div>
        <div class="field"><label>Prompt desta sessão — como o Muse deve responder as mensagens daqui</label>
          <textarea name="prompt" rows="4" placeholder="Ex.: Você é o atendente da Barbearia X. Responda curto e simpático, informe preços (corte R$ 40, barba R$ 30) e ofereça agendar. Nunca invente horários.">${esc(ev.prompt || '')}</textarea></div>
        <div class="field"><label><input type="checkbox" name="enabled" value="1"${chk(ev.enabled !== false)} style="width:auto"> Sessão ativa</label></div>
        <div class="field"><label><input type="checkbox" name="receive" value="1"${chk(ev.receive !== false)} style="width:auto"> Receber pedidos pelo WhatsApp</label></div>
        <div class="field"><label><input type="checkbox" name="reply" value="1"${chk(ev.reply !== false)} style="width:auto"> Responder pelo WhatsApp</label></div>
        <div class="field"><label><input type="checkbox" name="allowGroups" value="1"${chk(ev.allowGroups)} style="width:auto"> Aceitar mensagens de grupos</label></div>
        <div class="row">
          <button type="submit">${isNew ? 'Cadastrar sessão' : 'Salvar sessão'}</button>
          ${isNew ? '' : `<button type="submit" formaction="/settings/evolution/test" formnovalidate>Testar conexão</button>`}
        </div>
      </form>
      ${isNew ? '' : `
      <div class="field" style="margin-top:14px"><label>URL do webhook desta sessão — cole na Evolution (instância → Webhook, só MESSAGES_UPSERT)</label>
        <input type="text" readonly value="${host ? esc(`https://${host}/webhook/evolution/${ev.id}?secret=${evoWebhookSecret(ev)}`) : ''}" onclick="this.select()"></div>
      <div class="row">
        <form method="POST" action="/settings/evolution/secret" onsubmit="return confirm('Gerar um segredo novo? Você precisará atualizar a URL na Evolution.')">
          <input type="hidden" name="id" value="${esc(ev.id)}"><button type="submit">Novo segredo do webhook</button>
        </form>
        <form method="POST" action="/settings/evolution/delete" onsubmit="return confirm('Excluir esta sessão e suas credenciais?')">
          <input type="hidden" name="id" value="${esc(ev.id)}"><button type="submit" class="danger">Excluir sessão</button>
        </form>
      </div>`}
    </div>`;
  const sessionsHtml = evoSessions().map(ev => sessionCard(ev, false)).join('')
    + sessionCard({}, true)
    + '<div class="hint" style="margin-bottom:14px">Cada sessão é um número/instância da Evolution com credenciais, webhook e prompt próprios. As apikeys ficam criptografadas no servidor e nunca são mostradas de volta.</div>';
  return page('Configurações — Muse Control Hub', `
    <div class="topbar">
      <div><h1>Configurações</h1><div class="sub"><a href="/chat">Chat</a> · <a href="/muse">Painel do Muse</a> · <a href="/logout">Sair</a></div></div>
    </div>
    ${message ? `<div class="okmsg">${esc(message)}</div>` : ''}
    ${sessionsHtml}
    <div class="card"><div class="label">Trocar senha de acesso</div>
      <form method="POST" action="/settings/password">
        <div class="field"><label for="current">Senha atual</label>
          <input id="current" name="current" type="password" autocomplete="current-password" required></div>
        <div class="field"><label for="next">Nova senha (mínimo 10 caracteres)</label>
          <input id="next" name="next" type="password" autocomplete="new-password" minlength="10" required></div>
        <button type="submit">Salvar nova senha</button>
      </form>
      <div class="hint">Trocar a senha encerra as outras sessões abertas. O token da API do Muse não muda.</div>
    </div>
    <div class="card"><div class="label">Sessão</div>
      <form method="POST" action="/settings/session">
        <div class="field"><label for="days">Manter conectado por</label>
          <select id="days" name="days">
            <option value="1"${sel(1)}>1 dia</option>
            <option value="7"${sel(7)}>7 dias</option>
            <option value="30"${sel(30)}>30 dias</option>
          </select></div>
        <button type="submit">Salvar</button>
      </form>
    </div>
    <div class="card"><div class="label">Segurança</div>
      <div class="task" style="font-size:14px">Login com trava contra brute-force: 5 senhas erradas em 15 minutos bloqueiam o IP por 15 minutos, com atraso a cada erro. A sessão usa cookie HttpOnly assinado, e o token da API nunca aparece na URL.</div>
    </div>
    <div class="card"><div class="label">Conversa</div>
      <div class="row">
        <form method="POST" action="/settings/clear" onsubmit="return confirm('Apagar todo o histórico da conversa e a fila?')">
          <button type="submit" class="danger">Apagar histórico e fila</button>
        </form>
      </div>
    </div>`, '');
}

// ---------- servidor ----------
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const p = url.pathname;

  if (p === '/health') return sendJson(res, 200, { ok: true, status: queueStatus() });

  try {
    // Webhook da Evolution: /webhook/evolution/<id-da-sessao>?secret=...
    // Autenticado pelo segredo da sessão, sem cookie/Bearer.
    if (req.method === 'POST' && p.startsWith('/webhook/evolution')) {
      const sessionId = p.split('/')[3] || '';
      const session = evoSession(sessionId) || (evoSessions().length === 1 ? evoSessions()[0] : null);
      if (!session) return sendJson(res, 404, { error: 'sessão não encontrada' });
      const secret = url.searchParams.get('secret') || '';
      if (!timingSafeEqualStr(secret, evoWebhookSecret(session))) return sendJson(res, 403, { error: 'segredo inválido' });
      if (session.enabled === false) return sendJson(res, 200, { ok: true, ignored: 'sessão desativada' });
      const body = await readBody(req);
      const event = String(body.event || '').toUpperCase();
      if (event && event !== 'MESSAGES_UPSERT') return sendJson(res, 200, { ok: true, ignored: event });
      if (session.receive === false) return sendJson(res, 200, { ok: true, ignored: 'recebimento desativado' });
      const parsed = parseEvolutionMessage(body, session);
      if (!parsed) return sendJson(res, 200, { ok: true, ignored: 'sem texto ou remetente' });
      const task = {
        id: crypto.randomUUID(), text: parsed.text, status: 'pendente',
        createdAt: new Date().toISOString(), source: 'whatsapp',
        phone: parsed.phone, pushName: parsed.pushName,
        sessionId: session.id, sessionName: session.name || '', sessionPrompt: session.prompt || '',
      };
      state.tasks.push(task);
      state.messages.push({ from: 'user', text: parsed.text, at: task.createdAt, taskId: task.id, source: 'whatsapp', phone: parsed.phone, sessionId: session.id, sessionName: session.name || '' });
      save(); broadcast();
      return sendJson(res, 201, { ok: true, taskId: task.id, status: queueStatus() });
    }
    // Migração: link antigo com ?token= válido vira sessão e limpa a URL.
    const urlToken = url.searchParams.get('token');
    if (urlToken && HUB_TOKEN && timingSafeEqualStr(urlToken, HUB_TOKEN) && req.method === 'GET') {
      setSessionCookie(req, res);
      res.writeHead(302, { Location: p === '/' ? '/chat' : p });
      return res.end();
    }

    if (req.method === 'GET' && p === '/login') {
      if (authorized(req)) { res.writeHead(302, { Location: '/chat' }); return res.end(); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(loginPage());
    }
    if (req.method === 'POST' && p === '/login') {
      const ip = clientIp(req);
      const locked = loginLockedFor(ip);
      if (locked > 0) {
        res.writeHead(429, { 'Content-Type': 'text/html; charset=utf-8', 'Retry-After': String(locked) });
        return res.end(loginPage(`Muitas tentativas erradas. Tente de novo em ${Math.ceil(locked / 60)} min.`));
      }
      const { password } = await readBody(req);
      if (password && verifyPassword(String(password))) {
        loginAttempts.delete(ip);
        setSessionCookie(req, res);
        res.writeHead(302, { Location: '/chat' });
        return res.end();
      }
      const fails = registerLoginFailure(ip);
      await sleep(600 + fails * 400); // atraso progressivo contra brute-force
      res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(loginPage('Senha incorreta.'));
    }
    if (p === '/logout') {
      clearSessionCookie(res);
      res.writeHead(302, { Location: '/login' });
      return res.end();
    }

    if (!authorized(req)) {
      if (p.startsWith('/api/')) return sendJson(res, 401, { error: 'não autorizado' });
      res.writeHead(302, { Location: '/login' });
      return res.end();
    }
    // POSTs autenticados por cookie exigem header próprio (anti-CSRF);
    // a API do Muse usa Bearer e não é afetada.
    if (req.method === 'POST' && !bearerOk(req) && req.headers['x-hub-client'] !== '1'
        && !p.startsWith('/settings/')) {
      return sendJson(res, 403, { error: 'requisição recusada' });
    }

    if (req.method === 'GET' && (p === '/' || p === '/chat')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(chatPage());
    }
    if (req.method === 'GET' && p === '/muse') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(musePage());
    }
    if (req.method === 'GET' && p === '/settings') {
      const msg = url.searchParams.get('ok') ? 'Configuração salva.' : '';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(settingsPage(msg, req.headers.host));
    }
    if (req.method === 'POST' && p === '/settings/password') {
      const { current, next } = await readBody(req);
      if (!current || !verifyPassword(String(current))) {
        res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(settingsPage('Senha atual incorreta. Nada foi alterado.', req.headers.host));
      }
      if (!next || String(next).length < 10) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(settingsPage('A nova senha precisa de pelo menos 10 caracteres.', req.headers.host));
      }
      state.settings.passwordHash = hashPassword(String(next));
      state.settings.sessionVersion += 1; // encerra outras sessões
      save();
      setSessionCookie(req, res); // mantém esta sessão válida
      res.writeHead(302, { Location: '/settings?ok=1' });
      return res.end();
    }
    if (req.method === 'POST' && p === '/settings/session') {
      const { days } = await readBody(req);
      const parsed = parseInt(days, 10);
      if ([1, 7, 30].includes(parsed)) { state.settings.sessionDays = parsed; save(); }
      setSessionCookie(req, res);
      res.writeHead(302, { Location: '/settings?ok=1' });
      return res.end();
    }
    if (req.method === 'POST' && p === '/settings/clear') {
      state.tasks = []; state.messages = [];
      save(); broadcast();
      res.writeHead(302, { Location: '/settings?ok=1' });
      return res.end();
    }
    if (req.method === 'POST' && p === '/settings/evolution') {
      const body = await readBody(req);
      let session = body.id ? evoSession(String(body.id)) : null;
      if (!session) {
        session = { id: newSessionId(), webhookSecret: crypto.randomBytes(24).toString('hex') };
        evoSessions().push(session);
      }
      let urlValue = String(body.url || '').trim().replace(/\/+$/, '');
      if (urlValue && !/^https?:\/\//i.test(urlValue)) urlValue = 'https://' + urlValue;
      session.name = String(body.name || '').trim() || session.instance || 'Sessão';
      session.url = urlValue;
      session.instance = String(body.instance || '').trim();
      session.prompt = String(body.prompt || '').trim();
      if (body.apiKey && String(body.apiKey).trim()) session.apiKeyEnc = encryptSecret(String(body.apiKey).trim());
      session.enabled = body.enabled === '1';
      session.receive = body.receive === '1';
      session.reply = body.reply === '1';
      session.allowGroups = body.allowGroups === '1';
      evoWebhookSecret(session);
      save();
      res.writeHead(302, { Location: '/settings?ok=1' });
      return res.end();
    }
    if (req.method === 'POST' && p === '/settings/evolution/test') {
      const body = await readBody(req);
      const session = body.id ? evoSession(String(body.id)) : null;
      if (!evoConfigured(session)) {
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(settingsPage('Cadastre URL, instância e apikey desta sessão e salve antes de testar.', req.headers.host));
      }
      try {
        const { status, data } = await evoRequest(session, 'GET', `/instance/connectionState/${encodeURIComponent(session.instance)}`);
        const stateName = (data && data.instance && data.instance.state) || (data && data.state) || '';
        const msg = status === 200
          ? `Conexão OK na sessão "${session.name}". Estado da instância: ${stateName || 'respondendo'}.`
          : `A Evolution respondeu HTTP ${status} na sessão "${session.name}". Confira URL, instância e apikey.`;
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(settingsPage(msg, req.headers.host));
      } catch (e) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(settingsPage(`Não consegui alcançar a Evolution: ${e.message}`, req.headers.host));
      }
    }
    if (req.method === 'POST' && p === '/settings/evolution/secret') {
      const body = await readBody(req);
      const session = body.id ? evoSession(String(body.id)) : null;
      if (session) { session.webhookSecret = crypto.randomBytes(24).toString('hex'); save(); }
      res.writeHead(302, { Location: '/settings?ok=1' });
      return res.end();
    }
    if (req.method === 'POST' && p === '/settings/evolution/delete') {
      const body = await readBody(req);
      state.settings.evolutions = evoSessions().filter(x => x.id !== String(body.id || ''));
      save();
      res.writeHead(302, { Location: '/settings?ok=1' });
      return res.end();
    }
    if (req.method === 'GET' && p === '/api/queue') return sendJson(res, 200, snapshot());
    if (req.method === 'GET' && p === '/api/messages') return sendJson(res, 200, { messages: state.messages.slice(-100) });

    if (req.method === 'GET' && p === '/api/events') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      });
      res.write(': conectado\n\n');
      res.write(`data: ${JSON.stringify(snapshot())}\n\n`);
      sseClients.add(res);
      const ping = setInterval(() => { try { res.write(': ping\n\n'); } catch (_) {} }, 15000);
      req.on('close', () => { clearInterval(ping); sseClients.delete(res); });
      return;
    }

    if (req.method === 'POST' && p === '/api/tasks') {
      const { text } = await readBody(req);
      if (!text || !String(text).trim()) return sendJson(res, 400, { error: 'text é obrigatório' });
      const task = { id: crypto.randomUUID(), text: String(text).trim(), status: 'pendente', createdAt: new Date().toISOString() };
      state.tasks.push(task);
      state.messages.push({ from: 'user', text: task.text, at: task.createdAt, taskId: task.id });
      save(); broadcast();
      return sendJson(res, 201, { ok: true, task: { id: task.id, text: task.text }, status: queueStatus() });
    }

    if (req.method === 'POST' && p === '/api/reply') {
      const { text, taskId } = await readBody(req);
      if (!text || !String(text).trim()) return sendJson(res, 400, { error: 'text é obrigatório' });
      const task = (taskId && state.tasks.find(t => t.id === taskId && t.status === 'pendente')) || currentTask();
      if (task) { task.status = 'concluida'; task.repliedAt = new Date().toISOString(); }
      state.messages.push({ from: 'muse', text: String(text).trim(), at: new Date().toISOString(), taskId: task ? task.id : null });
      save(); broadcast();
      // Pedido que veio pelo WhatsApp recebe a resposta pelo WhatsApp.
      let whatsapp = null;
      const replySession = task && task.sessionId ? evoSession(task.sessionId) : null;
      if (task && task.source === 'whatsapp' && task.phone && replySession
          && replySession.enabled !== false && replySession.reply !== false && evoConfigured(replySession)) {
        try {
          const sent = await evoSendText(replySession, task.phone, String(text).trim());
          whatsapp = { sent: sent.status >= 200 && sent.status < 300, status: sent.status };
          if (!whatsapp.sent) console.error('Evolution recusou o envio:', sent.status, JSON.stringify(sent.data).slice(0, 200));
        } catch (e) {
          whatsapp = { sent: false, error: e.message };
          console.error('Falha ao enviar pela Evolution:', e.message);
        }
      }
      return sendJson(res, 200, { ok: true, status: queueStatus(), whatsapp, nextTask: currentTask() ? { id: currentTask().id, text: currentTask().text } : null });
    }

    return sendJson(res, 404, { error: 'rota não encontrada' });
  } catch (e) {
    console.error(e);
    return sendJson(res, 500, { error: 'erro interno' });
  }
});

server.listen(PORT, () => {
  console.log(`Muse Control Hub rodando em http://127.0.0.1:${PORT}`);
  console.log(`  /chat  -> você envia pedidos e recebe respostas`);
  console.log(`  /muse  -> painel do Muse`);
  if (!HUB_TOKEN) console.log('  AVISO: HUB_TOKEN não definido — qualquer um com a URL acessa. Defina na VPS/Coolify.');
});
