#!/usr/bin/env node
/**
 * ╔══════════════════════════════════════════════════════════════════════╗
 * ║  RideAssist — Single-File Admin Panel + UPI Gateway (Node.js)        ║
 * ║                                                                      ║
 * ║  INSTALL:  npm install express better-sqlite3                        ║
 * ║  RUN:      node admin.js                                             ║
 * ║  LOGIN:    admin / admin123                                          ║
 * ║  APP URL:  http://your-server:3000/api/...                           ║
 * ╚══════════════════════════════════════════════════════════════════════╝
 */

const express = require('express');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');

// ═══ Config (edit these or set env vars) ═══
const PORT = parseInt(process.env.PORT || '3000', 10);
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'admin123';
const QR_EXPIRY_MIN = parseInt(process.env.QR_EXPIRY_MINUTES || '15', 10);
const BASE_URL = process.env.BASE_URL || `http://localhost:${PORT}`;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'data', 'rideassist.db');

// Persistent JWT secret
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  const secretPath = path.join(path.dirname(DB_PATH), '.secret');
  fs.mkdirSync(path.dirname(DB_PATH), { recursive: true });
  if (fs.existsSync(secretPath)) JWT_SECRET = fs.readFileSync(secretPath, 'utf8').trim();
  else { JWT_SECRET = crypto.randomBytes(32).toString('hex'); fs.writeFileSync(secretPath, JWT_SECRET, { mode: 0o600 }); }
}

// ═══ DB ═══
const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS config (key TEXT PRIMARY KEY, value TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS plans (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, duration_days INTEGER NOT NULL, price REAL NOT NULL, daily_rate REAL NOT NULL DEFAULT 0, badge_text TEXT, description TEXT, features TEXT NOT NULL DEFAULT '[]', is_free_trial INTEGER NOT NULL DEFAULT 0, max_free_rides INTEGER NOT NULL DEFAULT 0, is_active INTEGER NOT NULL DEFAULT 1, display_order INTEGER NOT NULL DEFAULT 0, google_play_product_id TEXT NOT NULL DEFAULT '', created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT UNIQUE, phone TEXT, name TEXT, account_active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP, updated_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS user_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, plan_id INTEGER, plan_name TEXT, duration_days INTEGER, price_paid REAL DEFAULT 0, starts_at_utc TEXT, expires_at_utc TEXT, status TEXT DEFAULT 'active', is_free_trial INTEGER DEFAULT 0, max_free_rides INTEGER DEFAULT 0, remaining_free_rides INTEGER DEFAULT 0, order_id TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS gateway_api_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, label TEXT NOT NULL DEFAULT '', api_key TEXT UNIQUE NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT DEFAULT CURRENT_TIMESTAMP, last_used_at TEXT);
CREATE TABLE IF NOT EXISTS gateway_orders (id INTEGER PRIMARY KEY AUTOINCREMENT, order_id TEXT UNIQUE NOT NULL, api_key TEXT NOT NULL, amount REAL NOT NULL, upi_id TEXT, upi_intent_url TEXT, qr_image_url TEXT, plan_id INTEGER, plan_name TEXT, duration_days INTEGER, user_id INTEGER, status TEXT NOT NULL DEFAULT 'pending', submitted_utr TEXT, submitted_at_utc TEXT, utr TEXT, payment_time TEXT, expires_at_utc TEXT, created_at_utc TEXT DEFAULT CURRENT_TIMESTAMP, updated_at_utc TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE INDEX IF NOT EXISTS idx_go_user ON gateway_orders(user_id);
CREATE INDEX IF NOT EXISTS idx_go_status ON gateway_orders(status);
`);

// ═══ Crypto helpers ═══
function hashPassword(pw) { const salt = crypto.randomBytes(16).toString('hex'); return `scrypt$${salt}$${crypto.scryptSync(pw, salt, 64).toString('hex')}`; }
function verifyPassword(pw, stored) {
  const p = (stored || '').split('$'); if (p.length !== 3 || p[0] !== 'scrypt') return false;
  try { return crypto.timingSafeEqual(Buffer.from(p[2], 'hex'), Buffer.from(crypto.scryptSync(pw, p[1], 64).toString('hex'), 'hex')); } catch { return false; }
}
function signJWT(payload, expSec = 7 * 24 * 3600) {
  const h = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const now = Math.floor(Date.now() / 1000);
  const b = Buffer.from(JSON.stringify({ ...payload, iat: now, exp: now + expSec })).toString('base64url');
  return `${h}.${b}.${crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${b}`).digest('base64url')}`;
}
function verifyJWT(t) {
  try {
    const [h, b, s] = (t || '').split('.'); if (!h || !b || !s) return null;
    const exp = crypto.createHmac('sha256', JWT_SECRET).update(`${h}.${b}`).digest('base64url');
    if (!crypto.timingSafeEqual(Buffer.from(s), Buffer.from(exp))) return null;
    const p = JSON.parse(Buffer.from(b, 'base64url').toString());
    return p.exp && p.exp < Math.floor(Date.now() / 1000) ? null : p;
  } catch { return null; }
}

// ═══ Seed ═══
if (!db.prepare('SELECT COUNT(*) c FROM admins').get().c)
  db.prepare('INSERT INTO admins (username, password_hash) VALUES (?, ?)').run(ADMIN_USER, hashPassword(ADMIN_PASS));

const cfgUp = db.prepare('INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)');
for (const [k, v] of Object.entries({ payeeName: 'RideAssist', upiId: '', currency: 'INR', qrCodeImageUrl: '', gatewayMode: 'UPI Manual', telegramPaymentGroupUrl: 'https://t.me/FatakRide', enablePlayUserChoiceBilling: '0' })) cfgUp.run(k, v);

// ═══ Helpers ═══
const now = () => new Date().toISOString();
const randKey = () => 'FAM_' + crypto.randomBytes(20).toString('hex').toUpperCase();
const randOrderId = () => 'ORD' + crypto.randomBytes(8).toString('hex').toUpperCase();
const getCfg = k => (db.prepare('SELECT value FROM config WHERE key=?').get(k) || {}).value || '';

// ═══ Express ═══
const app = express();
app.use(express.json({ limit: '5mb' }));

const adminAuth = (req, res, next) => {
  const p = verifyJWT((req.headers.authorization || '').replace(/^Bearer /, ''));
  if (!p || p.role !== 'admin') return res.status(401).json({ error: 'Unauthorized' });
  req.admin = p; next();
};
const userAuth = (req, res, next) => {
  const p = verifyJWT((req.headers.authorization || '').replace(/^Bearer /, ''));
  if (!p || p.role !== 'user') return res.status(401).json({ success: false, message: 'Unauthorized', errorCode: 'UNAUTHORIZED' });
  req.user = p; next();
};
const apiKeyAuth = (req, res, next) => {
  const key = req.query.api_key || (req.body && req.body.api_key) || '';
  if (!key) return res.status(400).json({ status: 'error', message: 'api_key required' });
  const r = db.prepare('SELECT * FROM gateway_api_keys WHERE api_key=? AND active=1').get(key);
  if (!r) return res.status(401).json({ status: 'error', message: 'Invalid or inactive api_key' });
  db.prepare('UPDATE gateway_api_keys SET last_used_at=? WHERE id=?').run(now(), r.id);
  req.apiKey = key; next();
};

// ═══ Admin Auth ═══
app.post('/api/admin/login', (req, res) => {
  const { username, password } = req.body || {};
  const a = db.prepare('SELECT * FROM admins WHERE username=?').get(username);
  if (!a || !verifyPassword(password || '', a.password_hash)) return res.status(401).json({ error: 'Invalid credentials' });
  res.json({ token: signJWT({ role: 'admin', id: a.id, username: a.username }), username: a.username });
});
app.get('/api/admin/me', adminAuth, (req, res) => res.json({ id: req.admin.id, username: req.admin.username }));
app.post('/api/admin/change-password', adminAuth, (req, res) => {
  const p = (req.body || {}).new_password;
  if (!p || p.length < 6) return res.status(400).json({ error: 'Min 6 chars' });
  db.prepare('UPDATE admins SET password_hash=? WHERE id=?').run(hashPassword(p), req.admin.id);
  res.json({ ok: true });
});

// ═══ Admin Dashboard ═══
app.get('/api/admin/dashboard', adminAuth, (req, res) => res.json({
  total_plans: db.prepare('SELECT COUNT(*) c FROM plans').get().c,
  active_plans: db.prepare('SELECT COUNT(*) c FROM plans WHERE is_active=1').get().c,
  total_orders: db.prepare('SELECT COUNT(*) c FROM gateway_orders').get().c,
  paid_orders: db.prepare("SELECT COUNT(*) c FROM gateway_orders WHERE status='paid'").get().c,
  pending_verify: db.prepare("SELECT COUNT(*) c FROM gateway_orders WHERE status='pending_verification'").get().c,
  total_users: db.prepare('SELECT COUNT(*) c FROM users').get().c,
  active_subs: db.prepare("SELECT COUNT(*) c FROM user_subscriptions WHERE status='active' AND expires_at_utc > ?").get(now()).c,
  revenue_paid: db.prepare("SELECT COALESCE(SUM(amount),0) s FROM gateway_orders WHERE status='paid'").get().s,
  active_keys: db.prepare('SELECT COUNT(*) c FROM gateway_api_keys WHERE active=1').get().c,
}));

// ═══ Admin Plans ═══
app.get('/api/admin/plans', adminAuth, (req, res) => {
  const rows = db.prepare('SELECT * FROM plans ORDER BY display_order ASC, id DESC').all();
  rows.forEach(r => { try { r.features = JSON.parse(r.features || '[]'); } catch { r.features = []; } });
  res.json({ plans: rows });
});
app.put('/api/admin/plans/:id', adminAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (!db.prepare('SELECT id FROM plans WHERE id=?').get(id)) return res.status(404).json({ error: 'Plan not found' });
  const b = req.body || {}, allowed = ['name','duration_days','price','daily_rate','badge_text','description','features','is_free_trial','max_free_rides','is_active','display_order','google_play_product_id'];
  const upd = {};
  for (const f of allowed) if (f in b) upd[f] = b[f];
  if ('features' in upd && Array.isArray(upd.features)) upd.features = JSON.stringify(upd.features);
  const keys = Object.keys(upd);
  if (!keys.length) return res.json({ ok: true, id });
  db.prepare(`UPDATE plans SET ${keys.map(k => `${k}=?`).join(',')}, updated_at=CURRENT_TIMESTAMP WHERE id=?`).run(...keys.map(k => upd[k]), id);
  res.json({ ok: true, id });
});

// ═══ Admin Orders ═══
app.get('/api/admin/orders', adminAuth, (req, res) => {
  const s = req.query.status;
  let rows;
  if (s === 'pending') rows = db.prepare("SELECT * FROM gateway_orders WHERE status IN ('pending','pending_verification') ORDER BY id DESC LIMIT 500").all();
  else if (s) rows = db.prepare('SELECT * FROM gateway_orders WHERE status=? ORDER BY id DESC LIMIT 500').all(s);
  else rows = db.prepare('SELECT * FROM gateway_orders ORDER BY id DESC LIMIT 500').all();
  res.json({ orders: rows });
});
app.post('/api/admin/orders/:orderId/approve', adminAuth, (req, res) => {
  const orderId = req.params.orderId;
  const order = db.prepare('SELECT * FROM gateway_orders WHERE order_id=?').get(orderId);
  if (!order) return res.status(404).json({ error: 'Order not found' });
  if (order.status === 'paid') return res.status(400).json({ error: 'Already paid' });
  const utr = ((req.body || {}).utr || order.submitted_utr || '').trim();
  if (!/^\d{10,20}$/.test(utr)) return res.status(400).json({ error: 'UTR must be 10-20 digits' });
  if (db.prepare("SELECT order_id FROM gateway_orders WHERE utr=? AND status='paid' AND order_id != ?").get(utr, orderId))
    return res.status(409).json({ error: 'UTR already used' });
  db.prepare("UPDATE gateway_orders SET status='paid', utr=?, payment_time=?, updated_at_utc=? WHERE order_id=?").run(utr, now(), now(), orderId);
  if (order.user_id && order.plan_id) {
    const plan = db.prepare('SELECT * FROM plans WHERE id=?').get(order.plan_id);
    if (plan) {
      const start = new Date(), expiry = new Date(start.getTime() + plan.duration_days * 86400000);
      db.prepare(`INSERT INTO user_subscriptions (user_id, plan_id, plan_name, duration_days, price_paid, starts_at_utc, expires_at_utc, status, is_free_trial, max_free_rides, remaining_free_rides, order_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(order.user_id, plan.id, plan.name, plan.duration_days, order.amount, start.toISOString(), expiry.toISOString(), 'active', plan.is_free_trial ? 1 : 0, plan.max_free_rides, plan.max_free_rides, orderId);
    }
  }
  res.json({ ok: true });
});
app.post('/api/admin/orders/:orderId/reject', adminAuth, (req, res) => {
  db.prepare("UPDATE gateway_orders SET status='failed', updated_at_utc=? WHERE order_id=?").run(now(), req.params.orderId);
  res.json({ ok: true });
});
app.post('/api/admin/orders/:orderId/reset', adminAuth, (req, res) => {
  db.prepare("UPDATE gateway_orders SET status='pending', submitted_utr=NULL, submitted_at_utc=NULL, updated_at_utc=? WHERE order_id=?").run(now(), req.params.orderId);
  res.json({ ok: true });
});

// ═══ Admin API Keys ═══
app.get('/api/admin/keys', adminAuth, (req, res) => res.json({ keys: db.prepare('SELECT * FROM gateway_api_keys ORDER BY id DESC').all() }));
app.post('/api/admin/keys', adminAuth, (req, res) => {
  const label = (req.body || {}).label;
  if (!label) return res.status(400).json({ error: 'Label required' });
  const key = randKey();
  const r = db.prepare('INSERT INTO gateway_api_keys (label, api_key, active) VALUES (?, ?, 1)').run(label, key);
  res.json({ ok: true, id: r.lastInsertRowid, api_key: key });
});
app.post('/api/admin/keys/:id/toggle', adminAuth, (req, res) => {
  db.prepare('UPDATE gateway_api_keys SET active = CASE active WHEN 1 THEN 0 ELSE 1 END WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});
app.delete('/api/admin/keys/:id', adminAuth, (req, res) => {
  db.prepare('DELETE FROM gateway_api_keys WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// ═══ Admin Config ═══
app.get('/api/admin/config', adminAuth, (req, res) => {
  const cfg = {};
  db.prepare('SELECT key, value FROM config').all().forEach(r => cfg[r.key] = r.value);
  res.json({ config: cfg });
});
app.put('/api/admin/config', adminAuth, (req, res) => {
  const allowed = ['payeeName','upiId','currency','qrCodeImageUrl','gatewayMode','telegramPaymentGroupUrl','enablePlayUserChoiceBilling'];
  const st = db.prepare('INSERT INTO config (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value');
  for (const k of allowed) if (k in req.body) st.run(k, String(req.body[k]));
  res.json({ ok: true });
});

// ═══ Admin Users ═══
app.get('/api/admin/users', adminAuth, (req, res) => res.json({ users: db.prepare('SELECT * FROM users ORDER BY id DESC LIMIT 500').all() }));
app.post('/api/admin/users/:id/toggle-active', adminAuth, (req, res) => {
  db.prepare('UPDATE users SET account_active = CASE account_active WHEN 1 THEN 0 ELSE 1 END, updated_at=? WHERE id=?').run(now(), req.params.id);
  res.json({ ok: true });
});

// ═════════════════════════════════════════════════════
// APP-COMPATIBLE ROUTES (matches Android ApiResponse format)
// ═════════════════════════════════════════════════════
app.post('/api/auth/register', (req, res) => {
  const { device_id, name, phone } = req.body || {};
  if (!device_id) return res.status(400).json({ success: false, message: 'device_id required' });
  let user = db.prepare('SELECT * FROM users WHERE device_id=?').get(device_id);
  if (!user) {
    const info = db.prepare('INSERT INTO users (device_id, name, phone) VALUES (?, ?, ?)').run(device_id, name || '', phone || '');
    user = db.prepare('SELECT * FROM users WHERE id=?').get(info.lastInsertRowid);
    const ft = db.prepare('SELECT * FROM plans WHERE is_free_trial=1 AND is_active=1 ORDER BY display_order ASC LIMIT 1').get();
    if (ft) {
      const start = new Date(), expiry = new Date(start.getTime() + ft.duration_days * 86400000);
      db.prepare(`INSERT INTO user_subscriptions (user_id, plan_id, plan_name, duration_days, price_paid, starts_at_utc, expires_at_utc, status, is_free_trial, max_free_rides, remaining_free_rides) VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
        .run(user.id, ft.id, ft.name, ft.duration_days, 0, start.toISOString(), expiry.toISOString(), 'active', 1, ft.max_free_rides, ft.max_free_rides);
    }
  }
  res.json({ success: true, message: 'Success', data: { token: signJWT({ role: 'user', id: user.id, device_id: user.device_id }, 365 * 24 * 3600), user_id: user.id, name: user.name }, errorCode: null });
});

const formatPlan = r => ({ id: r.id, name: r.name, durationDays: r.duration_days, price: r.price, dailyRate: r.daily_rate, badgeText: r.badge_text, description: r.description, features: JSON.parse(r.features || '[]'), isFreeTrial: !!r.is_free_trial, maxFreeRides: r.max_free_rides, isActive: !!r.is_active, displayOrder: r.display_order, googlePlayProductId: r.google_play_product_id });
const plansHandler = (req, res) => res.json({ success: true, message: 'Success', errorCode: null, data: db.prepare('SELECT * FROM plans WHERE is_active=1 ORDER BY display_order ASC, id ASC').all().map(formatPlan) });
app.get('/api/plans', plansHandler);
app.get('/api/subscription/plans', plansHandler);

const statusHandler = (req, res) => {
  const user = db.prepare('SELECT * FROM users WHERE id=?').get(req.user.id);
  if (!user) return res.json({ success: false, message: 'User not found', data: null });
  const subs = db.prepare('SELECT * FROM user_subscriptions WHERE user_id=? ORDER BY id DESC').all(req.user.id);
  const active = subs.find(s => s.status === 'active' && new Date(s.expires_at_utc) > new Date());
  const queued = subs.filter(s => s.status === 'active' && s.id !== (active && active.id));
  const pending = db.prepare("SELECT * FROM gateway_orders WHERE user_id=? AND status='pending_verification' ORDER BY id DESC LIMIT 1").get(req.user.id);
  res.json({ success: true, message: 'Success', errorCode: null, data: {
    accountActive: !!user.account_active,
    hasActiveSubscription: !!active,
    isFreeTrialActive: active ? active.is_free_trial === 1 : false,
    isGracePeriodActive: false, gracePeriodEndsAtUtc: null,
    maxFreeRides: active ? active.max_free_rides : 0,
    remainingFreeTrialRides: active ? active.remaining_free_rides : 0,
    currentPlan: active ? { id: active.id, planName: active.plan_name, durationDays: active.duration_days, pricePaid: active.price_paid, startsAtUtc: active.starts_at_utc, expiresAtUtc: active.expires_at_utc, status: active.status, isFreeTrial: !!active.is_free_trial, maxFreeRides: active.max_free_rides } : null,
    queuedPlans: queued.map(s => ({ id: s.id, planName: s.plan_name, durationDays: s.duration_days, pricePaid: s.price_paid, startsAtUtc: s.starts_at_utc, expiresAtUtc: s.expires_at_utc, status: s.status, isFreeTrial: !!s.is_free_trial, maxFreeRides: s.max_free_rides })),
    pendingRequest: pending ? { id: pending.id, planId: pending.plan_id, planName: pending.plan_name, durationDays: pending.duration_days, amount: pending.amount, utrNumber: pending.submitted_utr, screenshotUrl: '', status: 'pending', adminNotes: '', createdAtUtc: pending.created_at_utc } : null,
  }});
};
app.get('/api/subscription/status', userAuth, statusHandler);
app.get('/api/subscription/my-status', userAuth, statusHandler);

const submitHandler = (req, res) => {
  const { planId, utrNumber } = req.body || {};
  if (!planId || !utrNumber) return res.status(400).json({ success: false, message: 'planId and utrNumber required' });
  const plan = db.prepare('SELECT * FROM plans WHERE id=? AND is_active=1').get(planId);
  if (!plan) return res.status(404).json({ success: false, message: 'Plan not found' });
  const orderId = randOrderId();
  db.prepare(`INSERT INTO gateway_orders (order_id, api_key, amount, plan_id, plan_name, duration_days, user_id, status, submitted_utr, submitted_at_utc, created_at_utc, updated_at_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(orderId, 'APP_USER_' + req.user.id, plan.price, plan.id, plan.name, plan.duration_days, req.user.id, 'pending_verification', utrNumber, now(), now(), now());
  res.json({ success: true, message: 'Payment submitted. Awaiting admin verification.', data: orderId, errorCode: null });
};
app.post('/api/payment/submit', userAuth, submitHandler);
app.post('/api/subscription/submit-payment', userAuth, submitHandler);

app.get('/api/subscription/history', userAuth, (req, res) => {
  const subs = db.prepare('SELECT * FROM user_subscriptions WHERE user_id=? ORDER BY id DESC').all(req.user.id);
  res.json({ success: true, message: 'Success', errorCode: null, data: subs.map(s => ({ id: s.id, planName: s.plan_name, durationDays: s.duration_days, pricePaid: s.price_paid, startsAtUtc: s.starts_at_utc, expiresAtUtc: s.expires_at_utc, status: s.status, isFreeTrial: !!s.is_free_trial, maxFreeRides: s.max_free_rides })) });
});

const cfgHandler = (req, res) => res.json({ success: true, message: 'Success', errorCode: null, data: {
  payeeName: getCfg('payeeName') || 'RideAssist', upiId: getCfg('upiId') || '',
  qrCodeImageUrl: getCfg('qrCodeImageUrl') || '', gatewayMode: getCfg('gatewayMode') || 'UPI Manual',
  razorpayKeyId: '', currency: getCfg('currency') || 'INR',
  telegramPaymentGroupUrl: getCfg('telegramPaymentGroupUrl') || 'https://t.me/FatakRide',
  enablePlayUserChoiceBilling: getCfg('enablePlayUserChoiceBilling') === '1',
}});
app.get('/api/payment/config', cfgHandler);
app.get('/api/payment/gateway-config', cfgHandler);

// ═════════════════════════════════════════════════════
// GATEWAY ROUTES (api_key based)
// ═════════════════════════════════════════════════════
app.get('/gateway/plans', apiKeyAuth, (req, res) => {
  res.json({ status: 'success', data: { list: db.prepare('SELECT * FROM plans WHERE is_active=1 ORDER BY display_order ASC, id ASC').all().map(formatPlan) } });
});
app.post('/gateway/orders/create', apiKeyAuth, (req, res) => {
  const { amount, plan_id, user_id } = req.body || {};
  let plan = null, amt = parseFloat(amount);
  if (plan_id) { plan = db.prepare('SELECT * FROM plans WHERE id=? AND is_active=1').get(plan_id); if (!plan) return res.status(404).json({ status: 'error', message: 'Plan not found' }); amt = plan.price; }
  if (!amt || amt <= 0) return res.status(400).json({ status: 'error', message: 'Valid amount or plan_id required' });
  const upiId = getCfg('upiId'); if (!upiId) return res.status(500).json({ status: 'error', message: 'UPI ID not configured' });
  const orderId = randOrderId();
  const q = new URLSearchParams({ pa: upiId, pn: getCfg('payeeName'), am: amt.toFixed(2), cu: getCfg('currency'), tn: 'Order ' + orderId, tr: orderId });
  const intent = 'upi://pay?' + q.toString();
  const qr = 'https://api.qrserver.com/v1/create-qr-code/?size=350x350&margin=10&data=' + encodeURIComponent(intent);
  const exp = new Date(Date.now() + QR_EXPIRY_MIN * 60000).toISOString();
  db.prepare(`INSERT INTO gateway_orders (order_id, api_key, amount, upi_id, upi_intent_url, qr_image_url, plan_id, plan_name, duration_days, user_id, status, expires_at_utc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(orderId, req.apiKey, amt, upiId, intent, qr, plan ? plan.id : null, plan ? plan.name : null, plan ? plan.duration_days : null, user_id || null, 'pending', exp);
  res.json({ status: 'success', data: { order_id: orderId, qr_url: `${BASE_URL}/gateway/qr/${orderId}`, upi_id: upiId, upi_intent_url: intent, amount: String(amt), expires_at: exp } });
});
app.post('/gateway/orders/:orderId/submit-utr', apiKeyAuth, (req, res) => {
  const { utr } = req.body || {};
  const o = db.prepare('SELECT * FROM gateway_orders WHERE order_id=?').get(req.params.orderId);
  if (!o) return res.status(404).json({ status: 'error', message: 'Order not found' });
  if (o.api_key !== req.apiKey) return res.status(403).json({ status: 'error', message: 'api_key mismatch' });
  if (!/^\d{10,20}$/.test(utr || '')) return res.status(400).json({ status: 'error', message: 'UTR must be 10-20 digits' });
  if (o.status === 'paid') return res.json({ status: 'success', message: 'Already paid', data: { order_id: o.order_id, utr: o.utr } });
  db.prepare("UPDATE gateway_orders SET submitted_utr=?, submitted_at_utc=?, status='pending_verification', updated_at_utc=? WHERE order_id=?").run(utr, now(), now(), o.order_id);
  res.json({ status: 'success', data: { order_id: o.order_id, utr, message: 'UTR submitted. Awaiting admin verification.' } });
});
app.get('/gateway/orders/:orderId/verify', apiKeyAuth, (req, res) => {
  const o = db.prepare('SELECT * FROM gateway_orders WHERE order_id=?').get(req.params.orderId);
  if (!o) return res.status(404).json({ status: 'error', message: 'Order not found' });
  if (o.api_key !== req.apiKey) return res.status(403).json({ status: 'error', message: 'api_key mismatch' });
  if (o.status === 'paid') return res.json({ status: 'success', data: { order_id: o.order_id, amount: o.amount, utr: o.utr, payment_time: o.payment_time, plan_id: o.plan_id, plan_name: o.plan_name, duration_days: o.duration_days } });
  if (o.status === 'failed' || o.status === 'expired') return res.json({ status: o.status, data: { order_id: o.order_id, amount: o.amount } });
  if (o.expires_at_utc && new Date(o.expires_at_utc) < new Date()) { db.prepare("UPDATE gateway_orders SET status='expired', updated_at_utc=? WHERE order_id=?").run(now(), o.order_id); return res.json({ status: 'expired', data: { order_id: o.order_id, amount: o.amount } }); }
  res.json({ status: 'pending', data: { order_id: o.order_id, amount: o.amount, submitted_utr: o.submitted_utr || null } });
});
app.get('/gateway/qr/:orderId', (req, res) => {
  const o = db.prepare('SELECT * FROM gateway_orders WHERE order_id=?').get(req.params.orderId);
  if (!o || !o.qr_image_url) return res.status(404).json({ status: 'error', message: 'QR not found' });
  res.redirect(o.qr_image_url);
});

// ═══ EMBEDDED HTML ═══
const _src = fs.readFileSync(__filename, 'utf8');
const HTML = _src.split('/*__HTML_START__')[1].split('__HTML_END__*/')[0].trim();

app.get('/', (req, res) => { res.setHeader('Content-Type', 'text/html; charset=utf-8'); res.send(HTML); });
app.use((req, res) => { if (req.path.startsWith('/api/') || req.path.startsWith('/gateway/')) return res.status(404).json({ error: 'Not found' }); res.status(404).send('Not found'); });
app.use((err, req, res, next) => { console.error(err); if (!res.headersSent) res.status(500).json({ error: err.message || 'Server error' }); });

app.listen(PORT, () => {
  console.log(`\n🚀 RideAssist Admin: ${BASE_URL}`);
  console.log(`   Login: ${ADMIN_USER} / ${ADMIN_PASS}`);
  console.log(`   App endpoints: ${BASE_URL}/api/...\n`);
});

/*__HTML_START__
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>RideAssist Admin</title>
<style>
:root{--bg:#0f172a;--bg2:#1e293b;--bg3:#334155;--primary:#6366f1;--primary-hover:#4f46e5;--success:#10b981;--warning:#f59e0b;--danger:#ef4444;--info:#3b82f6;--text:#f1f5f9;--text-muted:#94a3b8;--border:#334155}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
a{color:var(--primary);text-decoration:none}
button{cursor:pointer;font:inherit}
input,select,textarea{font:inherit}
.login-wrap{display:flex;align-items:center;justify-content:center;min-height:100vh;padding:20px;background:radial-gradient(circle at top,#1e293b,#0f172a 60%)}
.login-box{width:100%;max-width:400px;background:var(--bg2);border:1px solid var(--border);border-radius:16px;padding:40px 32px;box-shadow:0 25px 50px -12px rgba(0,0,0,.5)}
.login-box h1{font-size:26px;margin-bottom:6px;background:linear-gradient(135deg,#6366f1,#a855f7);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.login-box p{color:var(--text-muted);margin-bottom:28px;font-size:14px}
.field{margin-bottom:16px}
.field label{display:block;margin-bottom:6px;font-size:13px;color:var(--text-muted);font-weight:500}
.field input,.field select,.field textarea{width:100%;padding:10px 12px;background:var(--bg);border:1px solid var(--border);border-radius:8px;color:var(--text);font-size:14px;transition:border-color .15s}
.field input:focus,.field select:focus,.field textarea:focus{outline:none;border-color:var(--primary)}
.btn{padding:10px 18px;border:none;border-radius:8px;font-weight:500;font-size:14px;transition:all .15s}
.btn-primary{background:var(--primary);color:#fff}.btn-primary:hover{background:var(--primary-hover)}
.btn-success{background:var(--success);color:#fff}
.btn-danger{background:var(--danger);color:#fff}
.btn-ghost{background:transparent;color:var(--text-muted);border:1px solid var(--border)}.btn-ghost:hover{background:var(--bg3);color:var(--text)}
.btn-sm{padding:5px 10px;font-size:12px}.btn-full{width:100%}
.layout{display:grid;grid-template-columns:240px 1fr;min-height:100vh}
.sidebar{background:var(--bg2);border-right:1px solid var(--border);padding:24px 16px;position:sticky;top:0;height:100vh;overflow-y:auto}
.brand{font-size:20px;font-weight:700;margin-bottom:32px;padding:0 12px;background:linear-gradient(135deg,#6366f1,#a855f7);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.nav-item{display:flex;align-items:center;gap:10px;padding:10px 12px;border-radius:8px;color:var(--text-muted);margin-bottom:4px;font-size:14px;transition:all .15s;cursor:pointer}
.nav-item:hover{background:var(--bg3);color:var(--text)}
.nav-item.active{background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;box-shadow:0 4px 12px rgba(99,102,241,.3)}
.main{padding:32px;overflow-y:auto}
.page-title{font-size:24px;font-weight:700;margin-bottom:8px}
.page-desc{color:var(--text-muted);font-size:14px;margin-bottom:24px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:32px}
.card{background:var(--bg2);border:1px solid var(--border);border-radius:12px;padding:20px;transition:all .2s}
.card:hover{border-color:var(--primary);transform:translateY(-1px)}
.card-label{font-size:12px;color:var(--text-muted);text-transform:uppercase;letter-spacing:.5px;margin-bottom:8px}
.card-value{font-size:28px;font-weight:700}
.card-suffix{font-size:14px;color:var(--text-muted);margin-left:4px}
.card.revenue .card-value{color:var(--success)}.card.pending .card-value{color:var(--warning)}.card.users .card-value{color:var(--info)}
.panel{background:var(--bg2);border:1px solid var(--border);border-radius:12px;overflow:hidden}
.panel-header{display:flex;align-items:center;justify-content:space-between;padding:16px 20px;border-bottom:1px solid var(--border);gap:12px;flex-wrap:wrap}
.panel-body{padding:0;overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:12px 16px;background:var(--bg3);color:var(--text-muted);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.5px;white-space:nowrap}
td{padding:12px 16px;border-top:1px solid var(--border);vertical-align:middle}
tbody tr:hover{background:var(--bg3)}
.mono{font-family:'JetBrains Mono','Courier New',monospace;font-size:12px}
.badge{display:inline-block;padding:3px 8px;border-radius:6px;font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.3px}
.badge-success{background:rgba(16,185,129,.15);color:var(--success)}
.badge-warning{background:rgba(245,158,11,.15);color:var(--warning)}
.badge-danger{background:rgba(239,68,68,.15);color:var(--danger)}
.badge-info{background:rgba(59,130,246,.15);color:var(--info)}
.badge-muted{background:var(--bg3);color:var(--text-muted)}
.pill-group{display:flex;gap:4px;flex-wrap:wrap}
.pill{padding:2px 8px;background:rgba(99,102,241,.15);color:#a5b4fc;border-radius:999px;font-size:11px}
.filters{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.filters select{padding:6px 10px;background:var(--bg);border:1px solid var(--border);border-radius:6px;color:var(--text);font-size:13px}
.modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;z-index:100;padding:20px;animation:fadeIn .15s}
@keyframes fadeIn{from{opacity:0}}
.modal{background:var(--bg2);border:1px solid var(--border);border-radius:16px;width:100%;max-width:640px;max-height:90vh;display:flex;flex-direction:column;animation:slideUp .2s}
@keyframes slideUp{from{transform:translateY(20px);opacity:0}}
.modal-header{padding:20px 24px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between}
.modal-header h3{font-size:18px}
.modal-body{padding:20px 24px;overflow-y:auto}
.modal-footer{padding:16px 24px;border-top:1px solid var(--border);display:flex;gap:8px;justify-content:flex-end}
.modal-close{background:transparent;border:none;color:var(--text-muted);font-size:24px;line-height:1;padding:0 4px}
.form-row{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.form-row-3{display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px}
.form-row-full{grid-column:1/-1}
.toast-wrap{position:fixed;bottom:24px;right:24px;z-index:200;display:flex;flex-direction:column;gap:8px}
.toast{background:var(--bg2);border:1px solid var(--border);border-radius:8px;padding:12px 16px;font-size:14px;box-shadow:0 10px 20px rgba(0,0,0,.4);animation:slideLeft .2s;min-width:260px;display:flex;align-items:center;gap:10px}
@keyframes slideLeft{from{transform:translateX(100%);opacity:0}}
.toast.success{border-color:var(--success)}.toast.error{border-color:var(--danger)}
.toast.success::before{content:'✓';color:var(--success);font-weight:bold}
.toast.error::before{content:'✕';color:var(--danger);font-weight:bold}
.empty{padding:40px;text-align:center;color:var(--text-muted);font-size:14px}
.hint{background:rgba(99,102,241,.1);border:1px solid rgba(99,102,241,.3);border-radius:8px;padding:12px 16px;font-size:13px;color:var(--text-muted);margin-bottom:16px}
.hint code{background:var(--bg);padding:2px 6px;border-radius:4px;color:#a5b4fc}
</style>
</head>
<body>
<div id="app"></div>
<div class="toast-wrap" id="toastWrap"></div>
<script>
const state={token:localStorage.getItem('admin_token'),user:null,page:'dashboard',plansCache:[]};
const $=s=>document.querySelector(s);
const h=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const money=n=>'₹'+parseFloat(n||0).toFixed(2);
const fmtDate=s=>s?new Date(s).toLocaleString('en-IN',{dateStyle:'medium',timeStyle:'short'}):'—';
function toast(msg,type='success'){const el=document.createElement('div');el.className='toast '+type;el.textContent=msg;$('#toastWrap').appendChild(el);setTimeout(()=>el.remove(),3500)}
async function api(path,opts={}){
  const headers={'Content-Type':'application/json',...(opts.headers||{})};
  if(state.token&&!path.includes('/login'))headers['Authorization']='Bearer '+state.token;
  const res=await fetch(path,{...opts,headers});
  const j=await res.json().catch(()=>({}));
  if(!res.ok)throw new Error(j.error||j.message||'HTTP '+res.status);
  return j;
}
function renderLogin(){
  document.getElementById('app').innerHTML=`<div class="login-wrap"><div class="login-box"><h1>🚀 RideAssist</h1><p>Admin Panel · UPI Gateway</p><form id="loginForm"><div class="field"><label>Username</label><input name="username" value="admin" required></div><div class="field"><label>Password</label><input name="password" type="password" required></div><button class="btn btn-primary btn-full">Login</button></form></div></div>`;
  $('#loginForm').addEventListener('submit',async e=>{e.preventDefault();const fd=new FormData(e.target);try{const r=await api('/api/admin/login',{method:'POST',body:JSON.stringify({username:fd.get('username'),password:fd.get('password')})});state.token=r.token;state.user={username:r.username};localStorage.setItem('admin_token',r.token);render()}catch(err){toast(err.message,'error')}});
}
function navItem(id,label){return '<div class="nav-item '+(state.page===id?'active':'')+'" onclick="navigate(\''+id+'\')">'+label+'</div>'}
function navigate(p){state.page=p;render()}
function logout(){localStorage.removeItem('admin_token');state.token=null;state.user=null;render()}
window.navigate=navigate;window.logout=logout;
function render(){
  if(!state.token)return renderLogin();
  document.getElementById('app').innerHTML=`<div class="layout"><aside class="sidebar"><div class="brand">🚀 RideAssist</div>${navItem('dashboard','📊 Dashboard')}${navItem('plans','📦 Plans')}${navItem('orders','💳 Gateway Orders')}${navItem('users','👥 Users')}${navItem('keys','🔑 API Keys')}${navItem('settings','⚙️ Settings')}<div style="flex:1"></div><div class="nav-item" onclick="logout()">🚪 Logout</div></aside><main class="main" id="main"></main></div>`;
  loadPage(state.page);
}
function loadPage(page){
  $('#main').innerHTML='<div class="empty">Loading...</div>';
  const l={dashboard:loadDashboard,plans:loadPlans,orders:loadOrders,users:loadUsers,keys:loadKeys,settings:loadSettings};
  (l[page]||loadDashboard)();
}
async function loadDashboard(){
  try{const d=await api('/api/admin/dashboard');
  $('#main').innerHTML=`<div class="page-title">Dashboard</div><div class="page-desc">Overview</div><div class="cards"><div class="card revenue"><div class="card-label">Revenue</div><div class="card-value">${money(d.revenue_paid)}</div></div><div class="card"><div class="card-label">Paid Orders</div><div class="card-value">${d.paid_orders}</div></div><div class="card pending"><div class="card-label">Pending Verify</div><div class="card-value">${d.pending_verify}</div></div><div class="card users"><div class="card-label">Total Users</div><div class="card-value">${d.total_users}</div></div><div class="card"><div class="card-label">Active Subs</div><div class="card-value">${d.active_subs}</div></div><div class="card"><div class="card-label">Active Plans</div><div class="card-value">${d.active_plans}<span class="card-suffix">/ ${d.total_plans}</span></div></div><div class="card"><div class="card-label">Orders</div><div class="card-value">${d.total_orders}</div></div><div class="card"><div class="card-label">API Keys</div><div class="card-value">${d.active_keys}</div></div></div>`;
  }catch(e){$('#main').innerHTML='<div class="empty">Error: '+h(e.message)+'</div>'}
}
async function loadPlans(){
  const {plans}=await api('/api/admin/plans');state.plansCache=plans;
  $('#main').innerHTML=`<div class="page-title">Subscription Plans</div><div class="page-desc">Edit plans — app auto-refreshes via API</div><div class="panel"><div class="panel-body"><table><thead><tr><th>ID</th><th>Name</th><th>Price</th><th>Days</th><th>Features</th><th>Status</th><th></th></tr></thead><tbody>${plans.map(p=>`<tr><td class="mono">${p.id}</td><td><strong>${h(p.name)}</strong>${p.is_free_trial==1?' <span class="badge badge-info">TRIAL</span>':''}${p.badge_text?' <span class="badge badge-warning">'+h(p.badge_text)+'</span>':''}<br><span class="mono" style="color:var(--text-muted);font-size:10px">${h(p.google_play_product_id)}</span></td><td><strong>${money(p.price)}</strong><br><span style="color:var(--text-muted);font-size:11px">${money(p.daily_rate)}/day</span></td><td>${p.duration_days}d</td><td><div class="pill-group">${(p.features||[]).slice(0,3).map(f=>'<span class="pill">'+h(f)+'</span>').join('')}${(p.features||[]).length>3?'<span class="pill">+'+(p.features.length-3)+'</span>':''}</div></td><td>${p.is_active==1?'<span class="badge badge-success">Active</span>':'<span class="badge badge-muted">Off</span>'}</td><td><button class="btn btn-ghost btn-sm" onclick='editPlan(${JSON.stringify(p)})'>Edit</button></td></tr>`).join('')||'<tr><td colspan="7" class="empty">No plans</td></tr>'}</tbody></table></div></div>`;
}
window.editPlan=p=>{
  const m=document.createElement('div');m.className='modal-overlay';
  m.innerHTML=`<div class="modal"><div class="modal-header"><h3>Edit Plan #${p.id}</h3><button class="modal-close" onclick="closeModal()">×</button></div><div class="modal-body"><div class="form-row"><div class="field"><label>Name *</label><input id="f_name" value="${h(p.name)}"></div><div class="field"><label>Badge</label><input id="f_badge" value="${h(p.badge_text||'')}" placeholder="Popular"></div><div class="field"><label>Duration (days) *</label><input id="f_days" type="number" value="${p.duration_days}"></div><div class="field"><label>Display Order</label><input id="f_order" type="number" value="${p.display_order||0}"></div><div class="field"><label>Price (₹) *</label><input id="f_price" type="number" step="0.01" value="${p.price}"></div><div class="field"><label>Daily Rate (₹)</label><input id="f_daily" type="number" step="0.01" value="${p.daily_rate||0}"></div><div class="field form-row-full"><label>Description</label><textarea id="f_desc" rows="2">${h(p.description||'')}</textarea></div><div class="field form-row-full"><label>Features (one per line)</label><textarea id="f_features" rows="4">${(p.features||[]).join('\n')}</textarea></div><div class="field"><label>Max Free Rides</label><input id="f_maxfree" type="number" value="${p.max_free_rides||0}"></div><div class="field"><label>Google Play Product ID</label><input id="f_gpid" value="${h(p.google_play_product_id||'')}"></div><div class="field form-row-full"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" id="f_active" ${p.is_active==1?'checked':''}> Active</label><label style="display:flex;align-items:center;gap:8px;cursor:pointer;margin-top:8px"><input type="checkbox" id="f_trial" ${p.is_free_trial==1?'checked':''}> Free Trial (auto-applied on signup)</label></div></div></div><div class="modal-footer"><button class="btn btn-ghost" onclick="closeModal()">Cancel</button><button class="btn btn-primary" onclick="savePlan(${p.id})">Save</button></div></div>`;
  document.body.appendChild(m);window.closeModal=()=>m.remove();
};
window.savePlan=async id=>{
  const features=$('#f_features').value.split('\n').map(s=>s.trim()).filter(Boolean);
  try{await api('/api/admin/plans/'+id,{method:'PUT',body:JSON.stringify({name:$('#f_name').value,duration_days:parseInt($('#f_days').value),price:parseFloat($('#f_price').value),daily_rate:parseFloat($('#f_daily').value),badge_text:$('#f_badge').value||null,description:$('#f_desc').value||null,features,max_free_rides:parseInt($('#f_maxfree').value)||0,display_order:parseInt($('#f_order').value)||0,google_play_product_id:$('#f_gpid').value||'',is_active:$('#f_active').checked?1:0,is_free_trial:$('#f_trial').checked?1:0})});closeModal();toast('Plan updated ✅');loadPlans()}catch(e){toast(e.message,'error')}
};
async function loadOrders(){
  const status=window._of||'';
  const {orders}=await api('/api/admin/orders'+(status?'?status='+status:''));
  $('#main').innerHTML=`<div class="page-title">Gateway Orders</div><div class="page-desc">Approve after bank verification</div><div class="panel"><div class="panel-header"><div class="filters"><select onchange="window._of=this.value;loadOrders()"><option value="">All</option><option value="pending"${status==='pending'?' selected':''}>Pending</option><option value="pending_verification"${status==='pending_verification'?' selected':''}>UTR Submitted</option><option value="paid"${status==='paid'?' selected':''}>Paid</option><option value="expired"${status==='expired'?' selected':''}>Expired</option><option value="failed"${status==='failed'?' selected':''}>Rejected</option></select><button class="btn btn-ghost btn-sm" onclick="loadOrders()">Refresh</button></div></div><div class="panel-body"><table><thead><tr><th>Order ID</th><th>Plan</th><th>Amount</th><th>Status</th><th>Submitted UTR</th><th>Final UTR</th><th>Created</th><th>Actions</th></tr></thead><tbody>${orders.map(o=>{const b={paid:'success',pending:'warning',pending_verification:'info',expired:'muted',failed:'danger'};const l={pending_verification:'UTR Submitted',pending:'Pending',paid:'Paid',expired:'Expired',failed:'Rejected'};const a=o.status==='paid'?'<button class="btn btn-ghost btn-sm" onclick="copyText(\''+h(o.order_id)+'\')">Copy</button>':'<button class="btn btn-success btn-sm" onclick="approveOrder(\''+h(o.order_id)+'\',\''+h(o.submitted_utr||'')+'\')">Approve</button> <button class="btn btn-danger btn-sm" onclick="rejectOrder(\''+h(o.order_id)+'\')">Reject</button>'+(o.status==='pending_verification'?' <button class="btn btn-ghost btn-sm" onclick="resetOrder(\''+h(o.order_id)+'\')">Reset</button>':'');return '<tr><td class="mono">'+h(o.order_id)+'</td><td>'+(o.plan_name?h(o.plan_name)+'<br><span style="color:var(--text-muted);font-size:11px">'+o.duration_days+'d</span>':'—')+'</td><td><strong>'+money(o.amount)+'</strong></td><td><span class="badge badge-'+(b[o.status]||'muted')+'">'+(l[o.status]||o.status)+'</span></td><td class="mono">'+h(o.submitted_utr||'—')+'</td><td class="mono">'+h(o.utr||'—')+'</td><td style="font-size:12px;color:var(--text-muted)">'+fmtDate(o.created_at_utc)+'</td><td>'+a+'</td></tr>'}).join('')||'<tr><td colspan="8" class="empty">No orders</td></tr>'}</tbody></table></div></div>`;
}
window.copyText=t=>{navigator.clipboard.writeText(t);toast('Copied')};
window.approveOrder=async(id,utr)=>{const u=prompt('Final UTR:',utr||'');if(u===null||!u.trim())return;try{await api('/api/admin/orders/'+id+'/approve',{method:'POST',body:JSON.stringify({utr:u.trim()})});toast('Approved ✅');loadOrders()}catch(e){toast(e.message,'error')}};
window.rejectOrder=async id=>{if(!confirm('Reject?'))return;await api('/api/admin/orders/'+id+'/reject',{method:'POST'});toast('Rejected');loadOrders()};
window.resetOrder=async id=>{if(!confirm('Reset?'))return;await api('/api/admin/orders/'+id+'/reset',{method:'POST'});toast('Reset');loadOrders()};
async function loadUsers(){
  const {users}=await api('/api/admin/users');
  $('#main').innerHTML=`<div class="page-title">Users</div><div class="page-desc">Registered devices</div><div class="panel"><div class="panel-body"><table><thead><tr><th>ID</th><th>Device</th><th>Name</th><th>Phone</th><th>Status</th><th>Created</th><th>Actions</th></tr></thead><tbody>${users.map(u=>`<tr><td class="mono">${u.id}</td><td class="mono" style="font-size:11px">${h((u.device_id||'').slice(0,16))}...</td><td>${h(u.name||'—')}</td><td>${h(u.phone||'—')}</td><td>${u.account_active==1?'<span class="badge badge-success">Active</span>':'<span class="badge badge-danger">Disabled</span>'}</td><td style="font-size:12px;color:var(--text-muted)">${fmtDate(u.created_at)}</td><td><button class="btn btn-ghost btn-sm" onclick="toggleUser(${u.id})">${u.account_active==1?'Disable':'Enable'}</button></td></tr>`).join('')||'<tr><td colspan="7" class="empty">No users yet</td></tr>'}</tbody></table></div></div>`;
}
window.toggleUser=async id=>{await api('/api/admin/users/'+id+'/toggle-active',{method:'POST'});toast('Updated');loadUsers()};
async function loadKeys(){
  const {keys}=await api('/api/admin/keys');
  $('#main').innerHTML=`<div class="page-title">API Keys</div><div class="page-desc">For gateway integration</div><div class="panel"><div class="panel-header"><div class="hint" style="margin:0"><strong>Gateway endpoints:</strong><br><code>GET /gateway/plans?api_key=KEY</code><br><code>POST /gateway/orders/create?api_key=KEY</code><br><code>POST /gateway/orders/:id/submit-utr?api_key=KEY</code><br><code>GET /gateway/orders/:id/verify?api_key=KEY</code></div><button class="btn btn-primary" onclick="newKey()">+ New Key</button></div><div class="panel-body"><table><thead><tr><th>Label</th><th>API Key</th><th>Status</th><th>Last Used</th><th></th></tr></thead><tbody>${keys.map(k=>`<tr><td>${h(k.label)}</td><td class="mono" style="font-size:11px">${h(k.api_key)} <button class="btn btn-ghost btn-sm" onclick="copyText('${h(k.api_key)}')">Copy</button></td><td>${k.active==1?'<span class="badge badge-success">Active</span>':'<span class="badge badge-muted">Off</span>'}</td><td style="font-size:12px;color:var(--text-muted)">${fmtDate(k.last_used_at)}</td><td><button class="btn btn-ghost btn-sm" onclick="toggleKey(${k.id})">${k.active==1?'Disable':'Enable'}</button> <button class="btn btn-danger btn-sm" onclick="delKey(${k.id})">Del</button></td></tr>`).join('')||'<tr><td colspan="5" class="empty">No keys</td></tr>'}</tbody></table></div></div>`;
}
window.newKey=async()=>{const label=prompt('Key label (e.g. MyApp):');if(!label)return;try{const r=await api('/api/admin/keys',{method:'POST',body:JSON.stringify({label})});prompt('Save this API key (shown once):',r.api_key);loadKeys()}catch(e){toast(e.message,'error')}};
window.toggleKey=async id=>{await api('/api/admin/keys/'+id+'/toggle',{method:'POST'});loadKeys()};
window.delKey=async id=>{if(!confirm('Delete?'))return;await api('/api/admin/keys/'+id,{method:'DELETE'});loadKeys()};
async function loadSettings(){
  const {config}=await api('/api/admin/config');
  $('#main').innerHTML=`<div class="page-title">Settings</div><div class="page-desc">UPI gateway config</div><div class="panel"><div class="panel-header"><h3>UPI Gateway</h3></div><div style="padding:20px"><div class="form-row"><div class="field"><label>Payee Name</label><input id="s_payee" value="${h(config.payeeName||'')}"></div><div class="field"><label>UPI ID *</label><input id="s_upi" class="mono" value="${h(config.upiId||'')}" placeholder="example@fam"></div><div class="field"><label>Currency</label><input id="s_currency" value="${h(config.currency||'INR')}"></div><div class="field"><label>Mode</label><select id="s_mode"><option${config.gatewayMode==='UPI Manual'?' selected':''}>UPI Manual</option><option${config.gatewayMode==='UPI Auto'?' selected':''}>UPI Auto</option></select></div><div class="field form-row-full"><label>QR Image URL (fallback)</label><input id="s_qr" value="${h(config.qrCodeImageUrl||'')}"></div><div class="field form-row-full"><label>Telegram Group URL</label><input id="s_tele" value="${h(config.telegramPaymentGroupUrl||'')}"></div><div class="field form-row-full"><label style="display:flex;align-items:center;gap:8px;cursor:pointer"><input type="checkbox" id="s_play" ${config.enablePlayUserChoiceBilling==='1'?'checked':''}> Enable Play User Choice Billing</label></div></div><button class="btn btn-primary" onclick="saveConfig()">Save Settings</button></div></div><div class="panel" style="margin-top:20px"><div class="panel-header"><h3>Change Password</h3></div><div style="padding:20px"><div class="form-row-3"><div class="field"><label>New Password</label><input id="pwd1" type="password" minlength="6"></div><div class="field"><label>Confirm</label><input id="pwd2" type="password" minlength="6"></div><div class="field"><label>&nbsp;</label><button class="btn btn-primary btn-full" onclick="changePassword()">Change</button></div></div></div></div>`;
}
window.saveConfig=async()=>{try{await api('/api/admin/config',{method:'PUT',body:JSON.stringify({payeeName:$('#s_payee').value,upiId:$('#s_upi').value,currency:$('#s_currency').value,gatewayMode:$('#s_mode').value,qrCodeImageUrl:$('#s_qr').value,telegramPaymentGroupUrl:$('#s_tele').value,enablePlayUserChoiceBilling:$('#s_play').checked?'1':'0'})});toast('Settings saved ✅')}catch(e){toast(e.message,'error')}};
window.changePassword=async()=>{const p1=$('#pwd1').value,p2=$('#pwd2').value;if(p1!==p2)return toast('Passwords do not match','error');if(p1.length<6)return toast('Min 6 chars','error');try{await api('/api/admin/change-password',{method:'POST',body:JSON.stringify({new_password:p1})});toast('Password changed ✅')}catch(e){toast(e.message,'error')}};
if(state.token){api('/api/admin/me').then(()=>render()).catch(()=>{localStorage.removeItem('admin_token');state.token=null;render()})}else render();
</script>
</body>
</html>
__HTML_END__*/