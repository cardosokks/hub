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
    task: t ? { id: t.id, text: t.text, createdAt: t.createdAt, source: t.source || 'chat', phone: t.phone || null, pushName: t.pushName || '', sessionId: t.sessionId || null, sessionName: t.sessionName || '', sessionPrompt: t.sessionPrompt || '', hasImage: !!t.hasImage, messageId: t.messageId || '' } : null,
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
  const hasImage = !!(msg.imageMessage || msg.stickerMessage);
  if (!phone || (!String(text).trim() && !hasImage)) return null;
  return {
    phone,
    text: String(text).trim() || '[o cliente enviou uma imagem — pode ser a logo ou arte do negócio]',
    pushName: data.pushName || '',
    messageId: data.key.id || '',
    imageBase64: hasImage ? (data.message.base64 || msg.base64 || '') : '',
    imageMime: hasImage ? ((msg.imageMessage && msg.imageMessage.mimetype) || 'image/jpeg') : '',
  };
}

// ---------- sites de demonstração ----------
// O Muse envia pela API tudo que sabe do cliente (negócio, nicho, serviços,
// cores, logo) e o Hub gera uma landing page de demonstração em /demo/<id>.
// É só vitrine: faixa "DEMONSTRAÇÃO", marca d'água, noindex, expira em 7 dias
// e nenhum código/arquivo é entregue ao cliente. Ajustes são novas versões
// da mesma URL, conforme o cliente pede na conversa.
state.demos = state.demos || [];
state.webhookLog = state.webhookLog || [];
function logWebhook(entry) {
  state.webhookLog.push({ at: new Date().toISOString(), ...entry });
  if (state.webhookLog.length > 50) state.webhookLog = state.webhookLog.slice(-50);
  save();
}
const DEMO_DIR = path.join(path.dirname(DATA_FILE), 'demo-logos');
const demoById = id => state.demos.find(d => d.id === id) || null;
const DEMO_THEMES = {
  barbearia:   { bg: '#12100d', surface: '#1d1913', text: '#f3ead9', muted: '#b8a888', accent: '#c9a24b' },
  beleza:      { bg: '#fdf6f3', surface: '#ffffff', text: '#3d2b2b', muted: '#8a6d6d', accent: '#c4707e' },
  clinica:     { bg: '#f4f9f9', surface: '#ffffff', text: '#173a3a', muted: '#5d7d7d', accent: '#1f9d8f' },
  pet:         { bg: '#fffaf0', surface: '#ffffff', text: '#3a2e1a', muted: '#8a7550', accent: '#e08a2e' },
  oficina:     { bg: '#10151c', surface: '#18202b', text: '#e8eef5', muted: '#93a5b8', accent: '#e4572e' },
  fitness:     { bg: '#0e120e', surface: '#171d17', text: '#edf5ec', muted: '#9db39a', accent: '#7ac74f' },
  padrao:      { bg: '#101318', surface: '#1a1f28', text: '#eef1f6', muted: '#9aa6b8', accent: '#5b8def' },
};
function demoTheme(demo) {
  const base = DEMO_THEMES[demo.theme] || DEMO_THEMES.padrao;
  const clean = c => (/^#[0-9a-f]{6}$/i.test(c || '') ? c : null);
  return { ...base, accent: clean(demo.accentColor) || base.accent, bg: clean(demo.bgColor) || base.bg };
}
function slugify(text) {
  return String(text || 'demo').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'demo';
}
function saveDemoLogo(demo, dataUrl) {
  const match = /^data:image\/(png|jpe?g|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(dataUrl || ''));
  if (!match) return false;
  const buffer = Buffer.from(match[2], 'base64');
  if (buffer.length > 2 * 1024 * 1024) return false;
  fs.mkdirSync(DEMO_DIR, { recursive: true });
  const ext = match[1] === 'jpg' ? 'jpeg' : match[1];
  fs.writeFileSync(path.join(DEMO_DIR, demo.id + '.' + ext), buffer);
  demo.logoExt = ext;
  return true;
}
function upsertDemo(input) {
  let demo = input.id ? demoById(String(input.id)) : null;
  if (!demo) {
    demo = {
      id: slugify(input.businessName) + '-' + crypto.randomBytes(3).toString('hex'),
      createdAt: new Date().toISOString(), version: 0, status: 'pronta',
    };
    state.demos.push(demo);
  }
  const fields = ['businessName', 'niche', 'city', 'tagline', 'about', 'whatsapp', 'address',
    'hours', 'instagram', 'theme', 'accentColor', 'bgColor', 'clientName', 'clientPhone',
    'sessionId', 'notes', 'status'];
  for (const f of fields) if (input[f] !== undefined) demo[f] = String(input[f]).slice(0, 2000);
  if (Array.isArray(input.services)) {
    demo.services = input.services.slice(0, 24).map(s => ({
      name: String(s.name || '').slice(0, 120),
      price: String(s.price || '').slice(0, 40),
      description: String(s.description || '').slice(0, 240),
    })).filter(s => s.name);
  }
  if (Array.isArray(input.highlights)) demo.highlights = input.highlights.slice(0, 8).map(h => String(h).slice(0, 140));
  if (input.logoDataUrl) saveDemoLogo(demo, input.logoDataUrl);
  demo.version += 1;
  demo.updatedAt = new Date().toISOString();
  demo.expiresAt = new Date(Date.now() + 7 * 864e5).toISOString();
  save();
  return demo;
}
function demoPublic(demo, host) {
  return {
    id: demo.id, businessName: demo.businessName, niche: demo.niche, status: demo.status,
    version: demo.version, url: host ? `https://${host}/demo/${demo.id}` : `/demo/${demo.id}`,
    clientName: demo.clientName, clientPhone: demo.clientPhone,
    createdAt: demo.createdAt, updatedAt: demo.updatedAt, expiresAt: demo.expiresAt,
  };
}
function demoPage(demo) {
  const t = demoTheme(demo);
  const name = esc(demo.businessName || 'Seu negócio');
  const services = (demo.services || []).map(s => `
      <article class="service"><div><h3>${esc(s.name)}</h3>${s.description ? `<p>${esc(s.description)}</p>` : ''}</div>
      ${s.price ? `<strong>${esc(s.price)}</strong>` : ''}</article>`).join('');
  const highlights = (demo.highlights || []).map(h => `<li>${esc(h)}</li>`).join('');
  const wa = String(demo.whatsapp || '').replace(/\D/g, '');
  return `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${name} — demonstração</title>
<style>
  *{box-sizing:border-box} body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:${t.bg};color:${t.text}}
  .demo-bar{position:sticky;top:0;z-index:10;background:#111;color:#ffd75e;text-align:center;padding:10px 14px;font-size:13px;font-weight:700;letter-spacing:.04em}
  .wrap{max-width:880px;margin:0 auto;padding:0 20px 90px}
  header{padding:64px 0 40px;text-align:center}
  .logo{width:110px;height:110px;object-fit:contain;border-radius:24px;background:${t.surface};padding:10px;margin-bottom:18px}
  .initial{width:92px;height:92px;margin:0 auto 18px;border-radius:28px;background:${t.accent};color:#fff;display:grid;place-items:center;font-size:42px;font-weight:800}
  h1{font-size:clamp(34px,7vw,56px);line-height:1.05;margin:0 0 12px}
  .tagline{font-size:clamp(17px,3.5vw,22px);color:${t.muted};max-width:620px;margin:0 auto 28px;line-height:1.5}
  .cta{display:inline-block;background:${t.accent};color:#fff;text-decoration:none;font-weight:800;padding:16px 30px;border-radius:999px;font-size:17px;box-shadow:0 12px 30px rgba(0,0,0,.25)}
  section{margin-top:44px} h2{font-size:26px;margin:0 0 18px}
  .service{display:flex;justify-content:space-between;gap:18px;background:${t.surface};border-radius:18px;padding:20px;margin-bottom:12px;align-items:center}
  .service h3{margin:0 0 4px;font-size:18px} .service p{margin:0;color:${t.muted};line-height:1.45}
  .service strong{color:${t.accent};font-size:19px;white-space:nowrap}
  .card{background:${t.surface};border-radius:18px;padding:22px;line-height:1.65;color:${t.muted}}
  .card strong{color:${t.text}} ul{margin:0;padding-left:20px;line-height:1.9;color:${t.muted}}
  footer{text-align:center;color:${t.muted};margin-top:52px;font-size:14px;line-height:1.7}
  .watermark{position:fixed;inset:0;display:grid;place-items:center;pointer-events:none;z-index:5}
  .watermark span{transform:rotate(-24deg);font-size:clamp(52px,13vw,120px);font-weight:900;letter-spacing:.08em;color:${t.text};opacity:.055;white-space:nowrap}
  .float-cta{position:fixed;left:16px;right:16px;bottom:16px;z-index:10;text-align:center}
  .float-cta a{display:block;background:${t.accent};color:#fff;text-decoration:none;font-weight:800;padding:17px;border-radius:16px;font-size:17px;box-shadow:0 14px 34px rgba(0,0,0,.35)}
  @media(min-width:700px){.float-cta{display:none}}
</style></head><body>
<div class="demo-bar">DEMONSTRAÇÃO — site de exemplo criado pela Real Premise. Versão final após a contratação.</div>
<div class="watermark"><span>DEMONSTRAÇÃO</span></div>
<main class="wrap">
  <header>
    ${demo.logoExt ? `<img class="logo" src="/demo/${demo.id}/logo" alt="Logo de ${name}">` : `<div class="initial">${esc((demo.businessName || 'R').trim().charAt(0).toUpperCase())}</div>`}
    <h1>${name}</h1>
    <p class="tagline">${esc(demo.tagline || 'Agende seu horário online em menos de um minuto, sem precisar ligar.')}</p>
    ${wa ? `<a class="cta" href="https://wa.me/${wa}">Agendar pelo WhatsApp</a>` : '<span class="cta">Agendar horário</span>'}
  </header>
  ${services ? `<section><h2>Serviços</h2>${services}</section>` : ''}
  ${highlights ? `<section><h2>Por que escolher a gente</h2><div class="card"><ul>${highlights}</ul></div></section>` : ''}
  ${demo.about ? `<section><h2>Sobre nós</h2><div class="card">${esc(demo.about)}</div></section>` : ''}
  <section><h2>Informações</h2><div class="card">
    ${demo.address ? `<div><strong>Endereço:</strong> ${esc(demo.address)}</div>` : ''}
    ${demo.city ? `<div><strong>Cidade:</strong> ${esc(demo.city)}</div>` : ''}
    ${demo.hours ? `<div><strong>Horários:</strong> ${esc(demo.hours)}</div>` : ''}
    ${demo.instagram ? `<div><strong>Instagram:</strong> ${esc(demo.instagram)}</div>` : ''}
    <div><strong>Agendamento:</strong> online, com confirmação automática pelo WhatsApp.</div>
  </div></section>
  <footer>${name}<br>Site de demonstração — o endereço definitivo, com o nome do seu negócio, entra no ar após a contratação.</footer>
</main>
${wa ? `<div class="float-cta"><a href="https://wa.me/${wa}">Agendar pelo WhatsApp</a></div>` : ''}
</body></html>`;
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
  .wrap.wide{max-width:1080px}
  nav.main{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:16px}
  nav.main a{text-decoration:none;color:#9aa3b2;font-size:14px;font-weight:600;padding:9px 14px;border-radius:999px;border:1px solid #262c38;background:#141922}
  nav.main a:hover{color:#e8eaf0} nav.main a.active{background:#6d5cff;color:#fff;border-color:#6d5cff}
  .stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:16px}
  .stat{background:#171b22;border:1px solid #262c38;border-radius:16px;padding:16px}
  .stat b{font-size:28px;display:block;line-height:1.1} .stat span{color:#9aa3b2;font-size:13px}
  .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
  .session-card{display:flex;flex-direction:column;gap:8px}
  .session-head{display:flex;align-items:center;gap:12px}
  .avatar{width:46px;height:46px;border-radius:14px;background:#6d5cff;color:#fff;display:grid;place-items:center;font-size:20px;font-weight:800;flex:none}
  .session-name{font-size:17px;font-weight:700} .session-meta{color:#9aa3b2;font-size:13px}
  .badge{display:inline-block;font-size:11px;font-weight:700;letter-spacing:.05em;padding:3px 9px;border-radius:999px;background:#1c2b21;color:#4ade80}
  .badge.off{background:#2b2222;color:#f87171} .badge.wait{background:#2b2a1c;color:#facc15}
  .prompt-preview{color:#9aa3b2;font-size:13px;line-height:1.5;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
  .last-msg{background:#10141b;border:1px solid #222a38;border-radius:12px;padding:10px 12px;font-size:14px;line-height:1.45;color:#c6cdd9}
  .card-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:auto}
  .card-actions a,.card-actions button{flex:1;text-align:center;text-decoration:none;background:#232b3a;color:#e8eaf0;border-radius:10px;padding:10px 12px;font-size:14px;font-weight:600}
  .card-actions a.primary{background:#6d5cff;color:#fff}
  .tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px}
  .tabs a{text-decoration:none;color:#9aa3b2;font-size:13px;font-weight:600;padding:7px 12px;border-radius:999px;border:1px solid #262c38}
  .tabs a.active{background:#6d5cff;color:#fff;border-color:#6d5cff}
  .empty{text-align:center;color:#9aa3b2;padding:34px 18px;line-height:1.6}
  .sidebar{position:fixed;inset:0 auto 0 0;width:248px;background:#12161e;border-right:1px solid #232b3a;padding:20px 14px;display:flex;flex-direction:column;gap:4px;z-index:40;overflow-y:auto}
  .sidebar .brand{display:flex;align-items:center;gap:10px;padding:2px 8px 16px}
  .sidebar .brand .avatar{width:38px;height:38px;border-radius:11px;font-size:17px}
  .sidebar .brand b{font-size:16px} .sidebar .brand span{display:block;color:#9aa3b2;font-size:12px;font-weight:400}
  .sidebar a{display:flex;align-items:center;gap:10px;text-decoration:none;color:#aeb8c8;font-size:14px;font-weight:600;padding:10px 12px;border-radius:11px}
  .sidebar a:hover{background:#1a212e;color:#fff} .sidebar a.active{background:#6d5cff;color:#fff}
  .sidebar .side-label{font-size:11px;letter-spacing:.09em;text-transform:uppercase;color:#68738a;margin:16px 10px 6px}
  .sidebar .count{margin-left:auto;background:#facc15;color:#111;font-size:11px;font-weight:800;border-radius:999px;padding:1px 8px}
  .sidebar .spacer{flex:1}
  .wrap{max-width:860px}
  body.has-sidebar .wrap{margin-left:248px;max-width:1180px}
  .mobilebar{display:none}
  .thread{display:flex;gap:12px;align-items:center;text-decoration:none;color:inherit}
  .thread .avatar{width:44px;height:44px;font-size:17px}
  .thread-main{flex:1;min-width:0} .thread-name{font-weight:700}
  .thread-last{color:#9aa3b2;font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .thread-meta{text-align:right;color:#68738a;font-size:12px;flex:none}
  .section-title{font-size:17px;margin:22px 0 12px}
  @media (min-width:901px){ .wrap{padding:24px 26px 32px} }
  @media (max-width:900px){
    .sidebar{transform:translateX(-100%);transition:transform .25s ease;box-shadow:0 0 60px rgba(0,0,0,.5)}
    .sidebar.open{transform:none}
    body.has-sidebar .wrap{margin-left:0}
    .mobilebar{display:flex;align-items:center;gap:12px;margin-bottom:14px}
    .mobilebar button{padding:9px 13px;background:#1a212e}
    .mobilebar b{font-size:16px}
  }
  @media (max-width:760px){ .stats{grid-template-columns:repeat(2,1fr)} .grid{grid-template-columns:1fr} }
  @media (max-width:560px){
    .wrap{padding:12px 10px 16px} h1{font-size:20px} .msg{max-width:94%}
    .composer button{padding:12px 14px} .pill{font-size:12px}
  }
`;

function page(title, bodyHtml, script, wide) {
  return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head>
<body><div class="wrap${wide ? ' wide' : '' }">${bodyHtml}</div><script>${script}</script></body></html>`;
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


function nav(active) {
  const item = (href, label, key, count) => `<a href="${href}" class="${active === key ? 'active' : ''}">${label}${count ? `<span class="count">${count}</span>` : ''}</a>`;
  const pending = state.tasks.filter(t => t.status === 'pendente').length;
  const sessionItems = evoSessions().map(session => {
    const st = sessionStats(session);
    return item('/sessions/' + esc(session.id), esc(session.name || 'Sessão'), 'session-' + session.id, st.pending);
  }).join('');
  return `<aside class="sidebar" id="sidebar">
      <div class="brand"><div class="avatar">M</div><div><b>Muse Control Hub</b><span>Atendimento e vendas</span></div></div>
      ${item('/dashboard', 'Dashboard', 'dashboard')}
      ${item('/conversations', 'Conversas', 'conversations', pending)}
      ${item('/chat', 'Chat com o Muse', 'chat')}
      ${item('/muse', 'Painel do Muse', 'muse')}
      ${item('/demos', 'Demonstrações', 'demos')}
      <div class="side-label">Sessões WhatsApp</div>
      ${sessionItems || '<a href="/settings">+ Cadastrar sessão</a>'}
      <div class="spacer"></div>
      ${item('/settings', 'Configurações', 'settings')}
      ${item('/logout', 'Sair', 'logout')}
    </aside>
    <div class="mobilebar"><button type="button" onclick="document.getElementById('sidebar').classList.toggle('open')">☰</button><b>Muse Control Hub</b></div>
    <script>document.body.classList.add('has-sidebar');</script>`;
}
function conversations() {
  const threads = new Map();
  for (const m of state.messages) {
    const key = (m.sessionId || 'hub') + '|' + (m.phone || 'chat');
    if (!threads.has(key)) threads.set(key, {
      key, sessionId: m.sessionId || null, sessionName: m.sessionName || 'Chat do Hub',
      phone: m.phone || '', messages: [], pending: 0,
    });
    threads.get(key).messages.push(m);
  }
  for (const t of state.tasks) {
    if (t.status !== 'pendente') continue;
    const key = (t.sessionId || 'hub') + '|' + (t.phone || 'chat');
    if (threads.has(key)) threads.get(key).pending += 1;
  }
  return [...threads.values()]
    .map(t => ({ ...t, last: t.messages[t.messages.length - 1] }))
    .sort((a, b) => String(b.last.at).localeCompare(String(a.last.at)));
}
function conversationsPage(sessionFilter) {
  const all = conversations().filter(t => !sessionFilter || t.sessionId === sessionFilter);
  const rows = all.map(t => `
    <div class="card"><a class="thread" href="/conversations/${esc(t.sessionId || 'hub')}/${esc(t.phone || 'chat')}">
      <div class="avatar">${esc((t.sessionName || 'C').trim().charAt(0).toUpperCase())}</div>
      <div class="thread-main">
        <div class="thread-name">${esc(t.phone || 'Você')} <span class="badge">${esc(t.sessionName)}</span>
        ${t.pending ? `<span class="badge wait">${t.pending} aguardando resposta</span>` : ''}</div>
        <div class="thread-last">${t.last.from === 'user' ? 'Cliente: ' : 'Muse: '}${esc(String(t.last.text).slice(0, 120))}</div>
      </div>
      <div class="thread-meta">${esc(String(t.last.at).replace('T', ' ').slice(5, 16))}<br>${t.messages.length} mensagens</div>
    </a></div>`).join('');
  return page('Conversas — Muse Control Hub', `
    <div class="topbar"><div><h1>Conversas</h1><div class="sub">Cada cliente é uma conversa separada, mesmo dentro da mesma sessão.</div></div></div>
    ${nav('conversations')}
    <div class="tabs"><a href="/conversations" class="${!sessionFilter ? 'active' : ''}">Todas as sessões</a>${evoSessions().map(x => `<a href="/conversations?session=${esc(x.id)}" class="${sessionFilter === x.id ? 'active' : ''}">${esc(x.name || x.id)}</a>`).join('')}</div>
    ${rows || '<div class="card empty">Nenhuma conversa ainda. Quando um cliente chamar no WhatsApp, a conversa aparece aqui.</div>'}
  `, '', true);
}
function conversationPage(sessionId, phone) {
  const thread = conversations().find(t => (t.sessionId || 'hub') === sessionId && (t.phone || 'chat') === phone);
  if (!thread) return null;
  const session = thread.sessionId ? evoSession(thread.sessionId) : null;
  const msgHtml = thread.messages.map(m => `
    <div class="msg ${m.from}" style="align-self:${m.from === 'user' ? 'flex-end' : 'flex-start'}">
      <div class="who">${m.from === 'user' ? 'Cliente' : 'Muse'}</div>${esc(m.text)}
      <div class="time">${esc(String(m.at).replace('T', ' ').slice(0, 16))}</div></div>`).join('');
  return page('Conversa — Muse Control Hub', `
    <div class="topbar"><div><h1>${esc(thread.phone || 'Chat do Hub')}</h1>
      <div class="sub">${esc(thread.sessionName)}${session ? ' · instância ' + esc(session.instance || '') : ''}</div></div>
      ${thread.pending ? `<span class="badge wait">${thread.pending} aguardando resposta do Muse</span>` : '<span class="badge">em dia</span>'}</div>
    ${nav('conversations')}
    <div class="card"><div style="display:flex;flex-direction:column">${msgHtml}</div></div>
    ${session && thread.phone ? `<div class="card"><div class="label">Responder manualmente pelo WhatsApp desta sessão</div>
      <form method="POST" action="/conversations/send">
        <input type="hidden" name="sessionId" value="${esc(session.id)}">
        <input type="hidden" name="phone" value="${esc(thread.phone)}">
        <textarea name="text" rows="2" placeholder="Escreva a mensagem para o cliente…" required></textarea>
        <div style="margin-top:10px"><button type="submit">Enviar pelo WhatsApp</button></div>
      </form>
      <div class="hint">O Muse continua respondendo automaticamente as próximas mensagens desta conversa.</div></div>` : ''}
  `, '', true);
}
function sessionStats(session) {
  const tasks = state.tasks.filter(t => t.sessionId === session.id);
  const messages = state.messages.filter(m => m.sessionId === session.id);
  return {
    pending: tasks.filter(t => t.status === 'pendente').length,
    total: tasks.length,
    last: messages[messages.length - 1] || null,
    demos: (state.demos || []).filter(d => d.sessionId === session.id).length,
  };
}
function dashboardPage() {
  const pending = state.tasks.filter(t => t.status === 'pendente').length;
  const today = new Date().toISOString().slice(0, 10);
  const msgsToday = state.messages.filter(m => String(m.at).slice(0, 10) === today).length;
  const cards = evoSessions().map(session => {
    const st = sessionStats(session);
    const active = session.enabled !== false;
    return `<div class="card session-card">
      <div class="session-head">
        <div class="avatar">${esc((session.name || 'S').trim().charAt(0).toUpperCase())}</div>
        <div style="flex:1;min-width:0">
          <div class="session-name">${esc(session.name || 'Sessão')}</div>
          <div class="session-meta">${esc(session.instance || '')} · ${esc(String(session.url || '').replace(/^https?:\/\//, ''))}</div>
        </div>
        <span class="badge ${active ? '' : 'off'}">${active ? 'ATIVA' : 'PAUSADA'}</span>
      </div>
      ${st.pending ? `<span class="badge wait">${st.pending} pedido(s) na fila</span>` : ''}
      <div class="prompt-preview">${esc(session.prompt || 'Sem prompt cadastrado — o Muse responde de forma genérica nesta sessão.')}</div>
      ${st.last ? `<div class="last-msg"><strong>${st.last.from === 'user' ? 'Cliente' : 'Muse'}:</strong> ${esc(String(st.last.text).slice(0, 160))}</div>` : '<div class="last-msg">Nenhuma mensagem ainda nesta sessão.</div>'}
      <div class="session-meta">${st.total} pedidos · ${st.demos} demonstrações</div>
      <div class="card-actions">
        <a class="primary" href="/sessions/${esc(session.id)}">Abrir sessão</a>
        <a href="/chat?session=${esc(session.id)}">Conversa</a>
        <a href="/settings">Editar</a>
      </div>
    </div>`;
  }).join('');
  return page('Dashboard — Muse Control Hub', `
    <div class="topbar"><div><h1>Dashboard</h1><div class="sub">Suas sessões de atendimento e vendas em um só lugar.</div></div>
      <div class="pill"><span class="dot ${pending ? 'ready' : ''}"></span>${pending ? pending + ' pedido(s) na fila' : 'Fila livre'}</div></div>
    ${nav('dashboard')}
    <div class="stats">
      <div class="stat"><b>${evoSessions().length}</b><span>sessões cadastradas</span></div>
      <div class="stat"><b>${pending}</b><span>pedidos aguardando</span></div>
      <div class="stat"><b>${msgsToday}</b><span>mensagens hoje</span></div>
      <div class="stat"><b>${(state.demos || []).length}</b><span>sites de demonstração</span></div>
    </div>
    <h2 class="section-title">Sessões WhatsApp</h2>
    ${cards ? `<div class="grid">${cards}</div>` : `<div class="card empty">Nenhuma sessão ainda.<br><a href="/settings">Cadastre a primeira credencial da Evolution</a> e ela aparece aqui com conversa, prompt e demonstrações próprios.</div>`}
    <h2 class="section-title">Fila agora</h2>
    ${state.tasks.filter(t => t.status === 'pendente').length
      ? state.tasks.filter(t => t.status === 'pendente').map(t => `<div class="card"><span class="badge wait">aguardando</span> <strong>${esc(t.sessionName || 'Chat do Hub')}</strong> ${t.phone ? '· ' + esc(t.phone) : ''}<div class="task" style="font-size:15px;margin-top:6px">${esc(t.text)}</div></div>`).join('')
      : '<div class="card empty">Nenhum pedido aguardando. O Muse está em dia. ✅</div>'}
    <h2 class="section-title">Conversas recentes</h2>
    ${conversations().slice(0, 6).map(t => `<div class="card"><a class="thread" href="/conversations/${esc(t.sessionId || 'hub')}/${esc(t.phone || 'chat')}">
      <div class="avatar">${esc((t.sessionName || 'C').trim().charAt(0).toUpperCase())}</div>
      <div class="thread-main"><div class="thread-name">${esc(t.phone || 'Você')} <span class="badge">${esc(t.sessionName)}</span></div>
      <div class="thread-last">${esc(String(t.last.text).slice(0, 120))}</div></div>
      <div class="thread-meta">${esc(String(t.last.at).replace('T', ' ').slice(5, 16))}</div></a></div>`).join('')
      || '<div class="card empty">Nenhuma conversa ainda.</div>'}
    <div class="row"><a href="/conversations">Ver todas as conversas →</a></div>
  `, '', true);
}
function sessionPage(session, host) {
  const st = sessionStats(session);
  const messages = state.messages.filter(m => m.sessionId === session.id).slice(-30);
  const demos = (state.demos || []).filter(d => d.sessionId === session.id);
  const msgHtml = messages.length ? messages.map(m => `
    <div class="msg ${m.from}" style="align-self:${m.from === 'user' ? 'flex-end' : 'flex-start'}">
      <div class="who">${m.from === 'user' ? 'Cliente' : 'Muse'}</div>${esc(m.text)}
      <div class="time">${esc(String(m.at).replace('T', ' ').slice(0, 16))}</div></div>`).join('')
    : '<div class="empty">Nenhuma mensagem nesta sessão ainda.</div>';
  const demoHtml = demos.length ? demos.map(d => `
    <div class="last-msg" style="margin-bottom:8px"><strong>${esc(d.businessName || d.id)}</strong> · v${d.version}<br>
    <a href="/demo/${esc(d.id)}" target="_blank">${host ? 'https://' + esc(host) : ''}/demo/${esc(d.id)}</a></div>`).join('')
    : '<div class="hint">Nenhuma demonstração gerada por esta sessão.</div>';
  return page(session.name + ' — Muse Control Hub', `
    <div class="topbar"><div><h1>${esc(session.name || 'Sessão')}</h1>
      <div class="sub">${esc(session.instance || '')} · ${esc(session.url || '')}</div></div>
      <span class="badge ${session.enabled !== false ? '' : 'off'}">${session.enabled !== false ? 'ATIVA' : 'PAUSADA'}</span></div>
    ${nav('dashboard')}
    <div class="stats">
      <div class="stat"><b>${st.pending}</b><span>na fila agora</span></div>
      <div class="stat"><b>${st.total}</b><span>pedidos no total</span></div>
      <div class="stat"><b>${st.demos}</b><span>demonstrações</span></div>
      <div class="stat"><b>${session.reply !== false ? 'Sim' : 'Não'}</b><span>responde no WhatsApp</span></div>
    </div>
    <div class="grid">
      <div class="card"><div class="label">Prompt desta sessão</div>
        <div class="task" style="font-size:14px">${esc(session.prompt || 'Sem prompt cadastrado.')}</div>
        <div class="card-actions" style="margin-top:12px"><a href="/settings">Editar prompt e credenciais</a></div></div>
      <div class="card"><div class="label">Webhook desta sessão</div>
        <div class="field"><input type="text" readonly onclick="this.select()"
          value="${host ? esc(`https://${host}/webhook/evolution/${session.id}?secret=${evoWebhookSecret(session)}`) : ''}"></div>
        <div class="hint">Cole na Evolution (instância → Webhook, só MESSAGES_UPSERT, com Webhook Base64 ligado para receber logos).</div>
        <div class="label" style="margin-top:16px">Demonstrações desta sessão</div>${demoHtml}</div>
    </div>
    <div class="card" style="margin-top:12px"><div class="label">Últimos eventos do webhook</div>
      ${(state.webhookLog || []).filter(l => l.sessionId === session.id).slice(-8).reverse().map(l =>
        `<div class="last-msg" style="margin-bottom:8px">${esc(String(l.at).replace('T', ' ').slice(0, 19))} · <strong>${esc(l.result)}</strong>${l.phone ? ' · ' + esc(l.phone) : ''}${l.fromMe ? ' · enviada pelo próprio número (fromMe)' : ''}</div>`).join('')
        || '<div class="hint">Nenhum evento recebido ainda. Se você mandou mensagem e nada aparece aqui, o webhook não está chegando: confira a URL colada na Evolution e o evento MESSAGES_UPSERT.</div>'}
    </div>
    <div class="card" style="margin-top:12px"><div class="label">Conversa recente</div>
      <div style="display:flex;flex-direction:column">${msgHtml}</div></div>
  `, '', true);
}

function chatPage(sessionFilter) {
  return page('Chat — Muse Control Hub', `
    <div class="topbar">
      <div><h1>Chat</h1><div class="sub">Envie um pedido pro Muse e receba a resposta aqui.</div></div>
      <div class="pill"><span class="dot" id="statusDot"></span><span id="queueStatus">conectando…</span></div>
    </div>
    ${nav('chat')}
    <div class="tabs"><a href="/chat" class="${!sessionFilter ? 'active' : ''}">Todas</a>${evoSessions().map(x => `<a href="/chat?session=${esc(x.id)}" class="${sessionFilter === x.id ? 'active' : ''}">${esc(x.name || x.id)}</a>`).join('')}</div>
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
      const filter = ${JSON.stringify(sessionFilter || '')};
      renderMessages(msgsEl, filter ? s.messages.filter(m => m.sessionId === filter) : s.messages);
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
      <div><h1>Painel do Muse</h1><div class="sub">Onde o Muse lê o pedido e envia a resposta.</div></div>
      <div class="pill"><span class="dot" id="statusDot"></span><span id="queueStatus">conectando…</span></div>
    </div>
    ${nav('muse')}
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
    ${nav('settings')}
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
      if (!session) { logWebhook({ result: 'sessao_nao_encontrada', sessionId }); return sendJson(res, 404, { error: 'sessão não encontrada' }); }
      const secret = url.searchParams.get('secret') || '';
      if (!timingSafeEqualStr(secret, evoWebhookSecret(session))) { logWebhook({ result: 'segredo_invalido', sessionId: session.id }); return sendJson(res, 403, { error: 'segredo inválido' }); }
      if (session.enabled === false) { logWebhook({ result: 'sessao_desativada', sessionId: session.id }); return sendJson(res, 200, { ok: true, ignored: 'sessão desativada' }); }
      const body = await readBody(req);
      // A Evolution envia o evento como "messages.upsert" (minúsculo, com ponto),
      // não "MESSAGES_UPSERT" — normaliza antes de comparar.
      const event = String(body.event || '').toUpperCase().replace(/[.-]/g, '_');
      if (event && event !== 'MESSAGES_UPSERT') { logWebhook({ result: 'evento_ignorado', sessionId: session.id, event }); return sendJson(res, 200, { ok: true, ignored: event }); }
      if (session.receive === false) { logWebhook({ result: 'recebimento_desativado', sessionId: session.id }); return sendJson(res, 200, { ok: true, ignored: 'recebimento desativado' }); }
      const parsed = parseEvolutionMessage(body, session);
      if (!parsed) {
        const d = body && body.data;
        logWebhook({ result: 'ignorado_sem_texto_ou_remetente', sessionId: session.id,
          fromMe: !!(d && d.key && d.key.fromMe),
          remoteJid: (d && d.key && (d.key.remoteJidAlt || d.key.remoteJid)) || '' });
        return sendJson(res, 200, { ok: true, ignored: 'sem texto ou remetente' });
      }
      const task = {
        id: crypto.randomUUID(), text: parsed.text, status: 'pendente',
        createdAt: new Date().toISOString(), source: 'whatsapp',
        phone: parsed.phone, pushName: parsed.pushName,
        sessionId: session.id, sessionName: session.name || '', sessionPrompt: session.prompt || '',
        messageId: parsed.messageId || '', hasImage: !!parsed.imageBase64,
      };
      if (parsed.imageBase64) {
        try {
          fs.mkdirSync(DEMO_DIR, { recursive: true });
          fs.writeFileSync(path.join(DEMO_DIR, 'task-' + task.id + '.b64'),
            'data:' + parsed.imageMime + ';base64,' + parsed.imageBase64);
        } catch (e) { console.error('Não guardei a imagem da tarefa:', e.message); }
      }
      state.tasks.push(task);
      state.messages.push({ from: 'user', text: parsed.text, at: task.createdAt, taskId: task.id, source: 'whatsapp', phone: parsed.phone, sessionId: session.id, sessionName: session.name || '' });
      save(); broadcast();
      logWebhook({ result: 'recebido', sessionId: session.id, phone: parsed.phone });
      return sendJson(res, 201, { ok: true, taskId: task.id, status: queueStatus() });
    }

    // Site de demonstração: público pelo link, sem login, com marca d'água.
    if (req.method === 'GET' && p.startsWith('/demo/')) {
      const parts = p.split('/');
      const demo = demoById(parts[2] || '');
      if (!demo) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Demonstração não encontrada.'); }
      if (new Date(demo.expiresAt) < new Date()) {
        res.writeHead(410, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end('<!DOCTYPE html><html lang="pt-BR"><meta charset="utf-8"><body style="font-family:system-ui;text-align:center;padding:60px 20px"><h1>Demonstração expirada</h1><p>Chame a gente no WhatsApp que reativamos na hora.</p></body></html>');
      }
      if (parts[3] === 'logo' && demo.logoExt) {
        const file = path.join(DEMO_DIR, demo.id + '.' + demo.logoExt);
        if (fs.existsSync(file)) {
          res.writeHead(200, { 'Content-Type': 'image/' + demo.logoExt, 'Cache-Control': 'public, max-age=3600' });
          return res.end(fs.readFileSync(file));
        }
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Robots-Tag': 'noindex, nofollow' });
      return res.end(demoPage(demo));
    }

    // Migração: link antigo com ?token= válido vira sessão e limpa a URL.
    const urlToken = url.searchParams.get('token');
    if (urlToken && HUB_TOKEN && timingSafeEqualStr(urlToken, HUB_TOKEN) && req.method === 'GET') {
      setSessionCookie(req, res);
      res.writeHead(302, { Location: p === '/' ? '/dashboard' : p });
      return res.end();
    }

    if (req.method === 'GET' && p === '/login') {
      if (authorized(req)) { res.writeHead(302, { Location: '/dashboard' }); return res.end(); }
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
        res.writeHead(302, { Location: '/dashboard' });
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

    if (req.method === 'GET' && (p === '/' || p === '/dashboard')) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(dashboardPage());
    }
    if (req.method === 'GET' && p.startsWith('/sessions/')) {
      const session = evoSession(p.split('/')[2] || '');
      if (!session) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Sessão não encontrada.'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(sessionPage(session, req.headers.host));
    }

    if (req.method === 'GET' && p === '/conversations') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(conversationsPage(url.searchParams.get('session') || ''));
    }
    if (req.method === 'GET' && p.startsWith('/conversations/')) {
      const parts = p.split('/');
      const html = conversationPage(parts[2] || 'hub', parts[3] || 'chat');
      if (!html) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Conversa não encontrada.'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }
    if (req.method === 'POST' && p === '/conversations/send') {
      const body = await readBody(req);
      const session = evoSession(String(body.sessionId || ''));
      const phone = normalizePhone(body.phone);
      const text = String(body.text || '').trim();
      if (session && phone && text && evoConfigured(session)) {
        try { await evoSendText(session, phone, text); } catch (e) { console.error('Envio manual falhou:', e.message); }
        state.messages.push({ from: 'muse', text, at: new Date().toISOString(), source: 'whatsapp',
          phone, sessionId: session.id, sessionName: session.name || '', manual: true });
        save(); broadcast();
      }
      res.writeHead(302, { Location: `/conversations/${session ? session.id : 'hub'}/${phone || 'chat'}` });
      return res.end();
    }

    if (req.method === 'GET' && p === '/chat') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(chatPage(url.searchParams.get('session') || ''));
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

    if (req.method === 'GET' && p.startsWith('/api/tasks/') && p.endsWith('/media')) {
      const taskId = p.split('/')[3] || '';
      const file = path.join(DEMO_DIR, 'task-' + taskId + '.b64');
      if (!fs.existsSync(file)) return sendJson(res, 404, { error: 'sem imagem nesta tarefa (ative Webhook Base64 na Evolution)' });
      return sendJson(res, 200, { ok: true, logoDataUrl: fs.readFileSync(file, 'utf8') });
    }
    if (req.method === 'GET' && p === '/api/webhook-log') {
      return sendJson(res, 200, { log: state.webhookLog.slice(-50).reverse() });
    }
    // Fila de demonstrações: o Muse cria/atualiza e recebe a URL pública.
    if (req.method === 'GET' && p === '/api/demos') {
      return sendJson(res, 200, { demos: state.demos.map(d => demoPublic(d, req.headers.host)) });
    }
    if (req.method === 'POST' && p === '/api/demos') {
      const body = await readBody(req);
      if (!body.businessName && !body.id) return sendJson(res, 400, { error: 'businessName é obrigatório' });
      const demo = upsertDemo(body);
      return sendJson(res, 201, { ok: true, demo: demoPublic(demo, req.headers.host) });
    }
    if (req.method === 'DELETE' && p.startsWith('/api/demos/')) {
      const id = p.split('/')[3] || '';
      state.demos = state.demos.filter(d => d.id !== id);
      save();
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'GET' && p === '/demos') {
      const rows = state.demos.slice().reverse().map(d => {
        const pub = demoPublic(d, req.headers.host);
        const expired = new Date(d.expiresAt) < new Date();
        return `<div class="card"><div class="label">${esc(d.businessName || d.id)} · v${d.version}${expired ? ' · EXPIRADA' : ''}</div>
          <div class="task" style="font-size:14px">${esc(d.niche || '')} ${d.city ? '· ' + esc(d.city) : ''}<br>
          <a href="/demo/${d.id}" target="_blank">${esc(pub.url)}</a><br>
          Cliente: ${esc(d.clientName || '-')} ${d.clientPhone ? '· ' + esc(d.clientPhone) : ''} · expira em ${esc(String(d.expiresAt).slice(0, 10))}</div>
          <form method="POST" action="/demos/delete" onsubmit="return confirm('Excluir esta demonstração?')">
            <input type="hidden" name="id" value="${esc(d.id)}"><button type="submit" class="danger">Excluir</button></form></div>`;
      }).join('') || '<div class="card"><div class="task">Nenhuma demonstração gerada ainda. Quando um cliente pedir, o Muse cria pela API e o link aparece aqui.</div></div>';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(page('Demonstrações — Muse Control Hub', `
        <div class="topbar"><div><h1>Demonstrações</h1>
        <div class="sub">Links gerados para fechar vendas.</div></div></div>
        ${nav('demos')}
        ${rows}`, '', true));
    }
    if (req.method === 'POST' && p === '/demos/delete') {
      const body = await readBody(req);
      state.demos = state.demos.filter(d => d.id !== String(body.id || ''));
      save();
      res.writeHead(302, { Location: '/demos' });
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
      state.messages.push({ from: 'muse', text: String(text).trim(), at: new Date().toISOString(),
        taskId: task ? task.id : null, source: task ? task.source : 'chat',
        phone: task ? task.phone : null, sessionId: task ? task.sessionId : null,
        sessionName: task ? task.sessionName : '' });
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
