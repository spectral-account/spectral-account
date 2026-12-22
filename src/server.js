import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import argon2 from 'argon2';
import Database from 'better-sqlite3';
import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, timingSafeEqual } from 'node:crypto';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const env = process.env;
const required = ['SESSION_SECRET', 'ADMIN_USERNAME', 'ADMIN_PASSWORD'];
for (const key of required) {
  if (!env[key] || env[key].startsWith('replace-')) throw new Error(`${key} must be set in the environment`);
}
if (Buffer.byteLength(env.SESSION_SECRET) < 32) throw new Error('SESSION_SECRET must be at least 32 bytes');
if (env.ADMIN_PASSWORD.length < 14) throw new Error('ADMIN_PASSWORD must be at least 14 characters');

const dbPath = resolve(root, env.DATABASE_PATH || './data/accounts.sqlite');
mkdirSync(dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user','admin')),
 status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','locked')),
 created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
`);

const adminRow = db.prepare('SELECT id FROM users WHERE username = ?').get(env.ADMIN_USERNAME);
if (!adminRow) {
  const hash = await argon2.hash(env.ADMIN_PASSWORD, { type: argon2.argon2id });
  db.prepare('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)').run(env.ADMIN_USERNAME, hash, 'admin');
}

const app = express();
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: {
  defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'"],
  imgSrc: ["'self'", 'data:'], objectSrc: ["'none'"], baseUri: ["'self'"],
  frameAncestors: ["'none'"], formAction: ["'self'"]
}}}));
app.use(express.json({ limit: '10kb' }));
app.use(session({
  name: 'spectral.sid',
  secret: env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: env.NODE_ENV === 'production', maxAge: 1000*60*60*8 }
}));
app.use(express.static(resolve(root, 'public'), { dotfiles: 'deny' }));

const authLimiter = rateLimit({ windowMs: 15*60*1000, limit: 10, standardHeaders: 'draft-8', legacyHeaders: false });
const adminLimiter = rateLimit({ windowMs: 60*1000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false });
const getUser = id => db.prepare('SELECT id,username,role,status,created_at FROM users WHERE id=?').get(id);
const safeUser = req => req.session.userId ? getUser(req.session.userId) : null;
const requireAuth = (req,res,next) => {
  const user = safeUser(req);
  if (!user || user.status !== 'active') return res.status(401).json({ error: 'Vui lòng đăng nhập.' });
  req.user = user; next();
};
const requireAdmin = (req,res,next) => {
  if (req.user?.role !== 'admin') return res.status(403).json({ error: 'Không có quyền.' });
  next();
};
const validUsername = s => typeof s === 'string' && /^[a-zA-Z0-9_.-]{3,32}$/.test(s);
const validPassword = s => typeof s === 'string' && s.length >= 12 && s.length <= 128;

app.get('/api/me', (req,res) => {
  const u = safeUser(req);
  res.json({ user: u && u.status === 'active' ? u : null });
});
app.post('/api/register', authLimiter, async (req,res) => {
  const { username, password } = req.body ?? {};
  if (!validUsername(username) || !validPassword(password))
    return res.status(400).json({ error: 'Tên tài khoản 3–32 ký tự (chữ, số, _, ., -); mật khẩu 12–128 ký tự.' });
  try {
    const hash = await argon2.hash(password, { type: argon2.argon2id });
    const info = db.prepare('INSERT INTO users(username,password_hash) VALUES(?,?)').run(username, hash);
    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: 'Không tạo được phiên đăng nhập.' });
      req.session.userId = Number(info.lastInsertRowid);
      res.status(201).json({ user: getUser(req.session.userId) });
    });
  } catch (e) {
    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Tên tài khoản đã tồn tại.' });
    res.status(500).json({ error: 'Không thể tạo tài khoản.' });
  }
});
app.post('/api/login', authLimiter, async (req,res) => {
  const { username, password } = req.body ?? {};
  if (typeof username !== 'string' || typeof password !== 'string') return res.status(400).json({ error: 'Thiếu thông tin đăng nhập.' });
  const row = db.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').get(username);
  const ok = row && row.status === 'active' && await argon2.verify(row.password_hash, password).catch(() => false);
  if (!ok) return res.status(401).json({ error: 'Thông tin đăng nhập không hợp lệ.' });
  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: 'Không tạo được phiên đăng nhập.' });
    req.session.userId = row.id;
    res.json({ user: getUser(row.id) });
  });
});
app.post('/api/logout', (req,res) => req.session.destroy(() => {
  res.clearCookie('spectral.sid', { httpOnly: true, sameSite: 'strict', secure: env.NODE_ENV === 'production' });
  res.status(204).end();
}));
app.post('/api/password', requireAuth, authLimiter, async (req,res) => {
  const { currentPassword, newPassword } = req.body ?? {};
  const row = db.prepare('SELECT password_hash FROM users WHERE id=?').get(req.user.id);
  if (!row || !await argon2.verify(row.password_hash, String(currentPassword ?? '')).catch(() => false))
    return res.status(400).json({ error: 'Mật khẩu hiện tại không đúng.' });
  if (!validPassword(newPassword)) return res.status(400).json({ error: 'Mật khẩu mới phải dài 12–128 ký tự.' });
  const hash = await argon2.hash(newPassword, { type: argon2.argon2id });
  db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash, req.user.id);
  res.json({ ok: true });
});
app.get('/api/admin/users', requireAuth, requireAdmin, adminLimiter, (req,res) => {
  const users = db.prepare('SELECT id,username,role,status,created_at FROM users ORDER BY id DESC LIMIT 500').all();
  res.json({ users });
});
app.post('/api/admin/users', requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const { username, password } = req.body ?? {};
  if (!validUsername(username) || !validPassword(password)) return res.status(400).json({ error: 'Tên tài khoản hoặc mật khẩu không đạt yêu cầu.' });
  try {
    const hash = await argon2.hash(password, { type: argon2.argon2id });
    const info = db.prepare('INSERT INTO users(username,password_hash,role) VALUES(?,?,?)').run(username,hash,'user');
    res.status(201).json({ user: getUser(Number(info.lastInsertRowid)) });
  } catch (e) {
    if (e.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: 'Tên tài khoản đã tồn tại.' });
    res.status(500).json({ error: 'Không thể tạo tài khoản.' });
  }
});
app.patch('/api/admin/users/:id/status', requireAuth, requireAdmin, adminLimiter, (req,res) => {
  const id = Number(req.params.id);
  const { status } = req.body ?? {};
  if (!Number.isSafeInteger(id) || !['active','locked'].includes(status)) return res.status(400).json({ error: 'Dữ liệu không hợp lệ.' });
  const target = getUser(id);
  if (!target || target.role === 'admin') return res.status(404).json({ error: 'Không tìm thấy tài khoản người dùng.' });
  db.prepare('UPDATE users SET status=? WHERE id=?').run(status,id);
  res.json({ user: getUser(id) });
});
app.use('/api', (_req,res) => res.status(404).json({ error: 'API không tồn tại.' }));
const port = Number(env.PORT || 3000);
const host = env.HOST || '127.0.0.1';
app.listen(port, host, () => console.log(`Spectral Account listening on http://${host}:${port}`));
