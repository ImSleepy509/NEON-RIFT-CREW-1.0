// Accounts and cloud saves for Neon Rift Crew. No dependencies. Needs Node 22.13 or newer.
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto'), https = require('https');
const { promisify } = require('util');
const { DatabaseSync } = require('node:sqlite');
const scrypt = promisify(crypto.scrypt);

const PORT = +process.env.PORT || 3000;
const DB_FILE = process.env.DB_FILE || path.join(__dirname, 'accounts.db');
const PUB = path.join(__dirname, 'public');
const db = new DatabaseSync(DB_FILE);
db.exec(`
create table if not exists users(id integer primary key, email text unique not null, salt text not null, hash text not null, save text, updated integer);
create table if not exists sessions(token text primary key, user integer not null, created integer not null);
create table if not exists resets(user integer primary key, code text not null, expires integer not null, tries integer not null default 0);
`);

const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const SESSION_MS = 60 * 24 * 3600 * 1000;
const hits = new Map();
function limited(key, max, ms) {
  const now = Date.now(), list = (hits.get(key) || []).filter(t => now - t < ms);
  list.push(now); hits.set(key, list);
  return list.length > max;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of hits) if (!v.some(t => now - t < 3600000)) hits.delete(k); }, 600000).unref();

function sendMail(to, subject, text) {
  const key = process.env.RESEND_API_KEY, from = process.env.MAIL_FROM;
  if (!key || !from) { console.log(`[mail not configured] To: ${to}\n${subject}\n${text}\n`); return; }
  const body = JSON.stringify({ from, to, subject, text });
  const req = https.request('https://api.resend.com/emails', { method: 'POST', headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } },
    r => { r.resume(); if (r.statusCode >= 300) console.error('Mail API returned', r.statusCode); });
  req.on('error', e => console.error('Mail error', e.message)); req.end(body);
}

const validEmail = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPass = p => typeof p === 'string' && p.length >= 8 && p.length <= 200;
async function hashPw(pw, salt) { return (await scrypt(pw, salt, 64)).toString('hex'); }
function newSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('insert into sessions(token,user,created) values(?,?,?)').run(sha(token), userId, Date.now());
  return token;
}
function userFromReq(req) {
  const t = (req.headers.authorization || '').replace(/^Bearer /, '');
  if (!t) return null;
  const row = db.prepare('select user, created from sessions where token=?').get(sha(t));
  if (!row || Date.now() - row.created > SESSION_MS) return null;
  return row.user;
}
const parseSave = s => { try { return s ? JSON.parse(s) : null; } catch { return null; } };

const routes = {
  async register({ email, password }) {
    email = String(email || '').trim().toLowerCase();
    if (!validEmail(email)) return [400, { error: 'Enter a valid email address.' }];
    if (!validPass(password)) return [400, { error: 'Use a password with 8 or more characters.' }];
    if (db.prepare('select 1 from users where email=?').get(email)) return [409, { error: 'That email already has an account.' }];
    const salt = crypto.randomBytes(16).toString('hex'), hash = await hashPw(password, salt);
    const id = db.prepare('insert into users(email,salt,hash,updated) values(?,?,?,?)').run(email, salt, hash, Date.now()).lastInsertRowid;
    return [200, { token: newSession(Number(id)), email, save: null }];
  },
  async login({ email, password }) {
    email = String(email || '').trim().toLowerCase();
    const u = db.prepare('select * from users where email=?').get(email);
    const salt = u ? u.salt : 'x'.repeat(32), hash = await hashPw(String(password || ''), salt);
    const ok = u && crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(u.hash, 'hex'));
    if (!ok) return [401, { error: 'Wrong email or password.' }];
    return [200, { token: newSession(u.id), email: u.email, save: parseSave(u.save) }];
  },
  async logout(_, req) {
    const t = (req.headers.authorization || '').replace(/^Bearer /, '');
    if (t) db.prepare('delete from sessions where token=?').run(sha(t));
    return [200, { ok: true }];
  },
  async load(_, req) {
    const id = userFromReq(req); if (!id) return [401, { error: 'Please log in again.' }];
    return [200, { save: parseSave(db.prepare('select save from users where id=?').get(id).save) }];
  },
  async save({ data }, req) {
    const id = userFromReq(req); if (!id) return [401, { error: 'Please log in again.' }];
    if (!data || typeof data !== 'object' || Array.isArray(data)) return [400, { error: 'Invalid save.' }];
    const text = JSON.stringify(data);
    if (text.length > 200000) return [413, { error: 'Save is too large.' }];
    db.prepare('update users set save=?, updated=? where id=?').run(text, Date.now(), id);
    return [200, { ok: true }];
  },
  async 'reset-request'({ email }, req, ip) {
    email = String(email || '').trim().toLowerCase();
    if (limited('reset:' + email, 3, 3600000) || limited('resetip:' + ip, 10, 3600000)) return [429, { error: 'Too many requests. Try again later.' }];
    const u = validEmail(email) && db.prepare('select id from users where email=?').get(email);
    if (u) {
      const code = String(crypto.randomInt(0, 1000000)).padStart(6, '0');
      db.prepare('insert or replace into resets(user,code,expires,tries) values(?,?,?,0)').run(u.id, sha(code), Date.now() + 15 * 60000);
      sendMail(email, 'Your Neon Rift Crew recovery code', `Your recovery code is ${code}. It expires in 15 minutes. If you did not ask for it, ignore this email.`);
    }
    return [200, { ok: true }];
  },
  async reset({ email, code, password }) {
    email = String(email || '').trim().toLowerCase();
    if (!validPass(password)) return [400, { error: 'Use a password with 8 or more characters.' }];
    const u = db.prepare('select id from users where email=?').get(email);
    const r = u && db.prepare('select * from resets where user=?').get(u.id);
    const bad = [400, { error: 'That code is wrong or expired.' }];
    if (!r || r.expires < Date.now() || r.tries >= 5) return bad;
    db.prepare('update resets set tries=tries+1 where user=?').run(u.id);
    const a = Buffer.from(sha(String(code || '').trim()), 'hex'), b = Buffer.from(r.code, 'hex');
    if (!crypto.timingSafeEqual(a, b)) return bad;
    const salt = crypto.randomBytes(16).toString('hex');
    db.prepare('update users set salt=?, hash=? where id=?').run(salt, await hashPw(password, salt), u.id);
    db.prepare('delete from sessions where user=?').run(u.id);
    db.prepare('delete from resets where user=?').run(u.id);
    return [200, { ok: true }];
  },
};

const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.png': 'image/png', '.svg': 'image/svg+xml', '.json': 'application/json' };
const CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'";

http.createServer(async (req, res) => {
  const ip = (process.env.TRUST_PROXY ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '') || req.socket.remoteAddress;
  const send = (code, obj) => { res.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }); res.end(JSON.stringify(obj)); };
  try {
    const url = new URL(req.url, 'http://x');
    if (url.pathname === '/api/ping') return send(200, { ok: true });
    if (url.pathname.startsWith('/api/')) {
      if (req.method !== 'POST') return send(405, { error: 'Use POST.' });
      const name = url.pathname.slice(5), fn = routes[name];
      if (!fn) return send(404, { error: 'Not found.' });
      if (['login', 'register', 'reset'].includes(name) && limited('auth:' + ip, 20, 600000)) return send(429, { error: 'Too many attempts. Wait a few minutes.' });
      let body = '', size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 400000) return send(413, { error: 'Request too large.' }); body += chunk; }
      let data = {}; try { data = body ? JSON.parse(body) : {}; } catch { return send(400, { error: 'Bad request.' }); }
      const [code, out] = await fn(data, req, ip);
      return send(code, out);
    }
    let p = path.normalize(decodeURIComponent(url.pathname)).replace(/^(\.\.[/\\])+/, '');
    if (p === '/' || p === '\\') p = '/index.html';
    const file = path.join(PUB, p);
    if (!file.startsWith(PUB + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'content-type': TYPES[path.extname(file)] || 'application/octet-stream', 'content-security-policy': CSP, 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' });
    fs.createReadStream(file).pipe(res);
  } catch (e) { console.error(e); send(500, { error: 'Server error.' }); }
}).listen(PORT, () => console.log(`Neon Rift Crew server on http://localhost:${PORT}`));
