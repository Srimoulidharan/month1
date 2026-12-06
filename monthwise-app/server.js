
const express = require('express'), { Pool, types } = require('pg'), crypto = require('crypto'), path = require('path');
types.setTypeParser(20, v => parseInt(v, 10)); // BIGINT -> JS number (paise and ids stay well below 2^53)

const PORT = process.env.PORT || 3000;
if (!process.env.DATABASE_URL) { console.error('DATABASE_URL is not set. Add your Postgres (Neon) connection string.'); process.exit(1) }
const dbUrl = new URL(process.env.DATABASE_URL), local = ['localhost', '127.0.0.1'].includes(dbUrl.hostname);
['sslmode', 'channel_binding'].forEach(k => dbUrl.searchParams.delete(k));
const pool = new Pool({ connectionString: dbUrl.toString(), ssl: local ? false : { rejectUnauthorized: false }, max: 5, idleTimeoutMillis: 20000 });
pool.on('error', e => console.error('Database pool error:', e.message));
const q = (t, p) => pool.query(t, p);
async function tx(fn) {
  const c = await pool.connect();
  try { await c.query('BEGIN'); const r = await fn(c); await c.query('COMMIT'); return r }
  catch (e) { await c.query('ROLLBACK').catch(() => {}); throw e }
  finally { c.release() }
}

async function initDb() {
  await q(`
CREATE TABLE IF NOT EXISTS users(
  id SERIAL PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL DEFAULT '',
  pw_hash TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS sessions(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS reset_tokens(
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires_at BIGINT NOT NULL);
-- One row per user per month; money is stored in paise (integers) to avoid rounding drift.
CREATE TABLE IF NOT EXISTS months(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, ym TEXT NOT NULL CHECK(ym ~ '^[0-9]{4}-(0[1-9]|1[0-2])$'),
  salary BIGINT NOT NULL CHECK(salary > 0), rent BIGINT NOT NULL CHECK(rent >= 0 AND rent <= salary),
  saved BOOLEAN NOT NULL DEFAULT false, updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY(user_id, ym));
CREATE TABLE IF NOT EXISTS month_categories(
  user_id INTEGER NOT NULL, ym TEXT NOT NULL, category TEXT NOT NULL, percent DOUBLE PRECISION NOT NULL, allocated BIGINT,
  PRIMARY KEY(user_id, ym, category), FOREIGN KEY(user_id, ym) REFERENCES months(user_id, ym) ON DELETE CASCADE);
CREATE TABLE IF NOT EXISTS expenses(
  id BIGSERIAL PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL, amount BIGINT NOT NULL CHECK(amount > 0), category TEXT NOT NULL, date TEXT NOT NULL,
  pay TEXT NOT NULL, notes TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_exp_user_date ON expenses(user_id, date);`);
  await q('DELETE FROM sessions WHERE expires_at < $1', [Date.now()]);
}

const CATS = ['PG Rent', 'Food', 'Travel', 'Medical', 'Mobile & Bills', 'Shopping & Personal', 'Miscellaneous', 'Savings'];
const OTH = CATS.slice(1), SPEND = CATS.slice(0, 7), PAY = ['UPI', 'Cash', 'Debit Card', 'Credit Card', 'Net Banking'];
const YM = /^\d{4}-(0[1-9]|1[0-2])$/, MAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const pwOk = p => typeof p === 'string' && p.length >= 8 && p.length <= 128 && /[a-z]/.test(p) && /[A-Z]/.test(p) && /\d/.test(p);
const PWMSG = 'Password needs 8+ characters with an uppercase letter, a lowercase letter and a number.';

/* ---------- security helpers ---------- */
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
function hashPw(pw) { const salt = crypto.randomBytes(16); return salt.toString('hex') + ':' + crypto.scryptSync(pw, salt, 64).toString('hex') }
function checkPw(pw, stored) {
  const [s, h] = stored.split(':'); const a = crypto.scryptSync(pw, Buffer.from(s, 'hex'), 64), b = Buffer.from(h, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
const DUMMY = hashPw('not-a-real-password'); // keeps login timing similar for unknown emails
const tries = new Map();
function throttled(key) { const now = Date.now(), t = (tries.get(key) || []).filter(x => now - x < 15 * 60e3); tries.set(key, t); return t.length >= 10 }
const noteTry = key => tries.set(key, [...(tries.get(key) || []), Date.now()]);

async function startSession(req, res, uid) {
  const token = crypto.randomBytes(32).toString('hex'), exp = Date.now() + 30 * 864e5;
  await q('INSERT INTO sessions VALUES($1,$2,$3)', [sha(token), uid, exp]);
  res.setHeader('Set-Cookie', `mw_sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${30 * 86400}${req.secure ? '; Secure' : ''}`);
}
const cookieOf = req => (req.headers.cookie || '').split(';').map(c => c.trim().split('=')).find(([k]) => k === 'mw_sid')?.[1];
const bad = (res, m, code = 400) => res.status(code).json({ error: m });
const h = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(e => { console.error(e); if (!res.headersSent) bad(res, 'Something went wrong. Please try again.', 500) });
const auth = h(async (req, res, next) => {
  const t = cookieOf(req), r = t && await q('SELECT user_id FROM sessions WHERE token_hash=$1 AND expires_at>$2', [sha(t), Date.now()]);
  if (!r || !r.rows[0]) return bad(res, 'Please log in.', 401);
  req.uid = r.rows[0].user_id; next();
});

/* ---------- finance logic (paise) ---------- */
function calc(sal, rent, pct) {
  const sum = OTH.reduce((a, c) => a + pct[c], 0), total = rent / sal * 100 + sum, ok = Math.abs(100 - total) < 0.005;
  if (!ok) return { ok, total };
  const pool = sal - rent, alloc = { 'PG Rent': rent };
  if (sum > 0) { // largest-remainder rounding so categories add up to the exact salary
    const raw = OTH.map(c => pool * pct[c] / sum), fl = raw.map(Math.floor); let rem = pool - fl.reduce((a, b) => a + b, 0);
    raw.map((v, i) => [v - fl[i], i]).sort((a, b) => b[0] - a[0]).slice(0, rem).forEach(([, i]) => fl[i]++);
    OTH.forEach((c, i) => alloc[c] = fl[i]);
  } else OTH.forEach(c => alloc[c] = 0);
  return { ok, total, alloc };
}

async function getData(uid) {
  const u = (await q('SELECT email,name FROM users WHERE id=$1', [uid])).rows[0], months = {};
  for (const m of (await q('SELECT ym,salary,rent,saved FROM months WHERE user_id=$1', [uid])).rows)
    months[m.ym] = { salary: m.salary, rent: m.rent, saved: m.saved, pct: {}, alloc: m.saved ? {} : null };
  for (const c of (await q('SELECT ym,category,percent,allocated FROM month_categories WHERE user_id=$1', [uid])).rows) {
    const m = months[c.ym]; if (!m) continue;
    if (c.category !== 'PG Rent') m.pct[c.category] = c.percent;
    if (m.alloc && c.allocated != null) m.alloc[c.category] = c.allocated;
  }
  const expenses = (await q('SELECT id,name,amount AS amt,category AS cat,date,pay,notes FROM expenses WHERE user_id=$1 ORDER BY date,id', [uid])).rows;
  return { email: u.email, name: u.name, months, expenses };
}

/* ---------- app ---------- */
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '100kb' }));
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin' }); next() });
app.use('/api', (req, res, next) => { res.set('Cache-Control', 'no-store'); next() });

app.post('/api/register', h(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = req.body.password;
  if (!MAIL.test(email)) return bad(res, 'Enter a valid email address.');
  if (!pwOk(pw)) return bad(res, PWMSG);
  try {
    const id = (await q('INSERT INTO users(email,pw_hash) VALUES($1,$2) RETURNING id', [email, hashPw(pw)])).rows[0].id;
    await startSession(req, res, id); res.json(await getData(id));
  } catch (e) {
    if (e.code === '23505') return bad(res, 'An account with this email already exists. Log in instead.', 409);
    throw e;
  }
}));

app.post('/api/login', h(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), key = req.ip + '|' + email;
  if (throttled(key)) return bad(res, 'Too many attempts. Try again in a few minutes.', 429);
  const u = (await q('SELECT id,pw_hash FROM users WHERE email=$1', [email])).rows[0], ok = checkPw(String(req.body.password || ''), u ? u.pw_hash : DUMMY);
  if (!u || !ok) { noteTry(key); return bad(res, 'Email or password is incorrect.', 401) }
  await startSession(req, res, u.id); res.json(await getData(u.id));
}));

app.post('/api/logout', h(async (req, res) => {
  const t = cookieOf(req); if (t) await q('DELETE FROM sessions WHERE token_hash=$1', [sha(t)]);
  res.setHeader('Set-Cookie', 'mw_sid=; HttpOnly; Path=/; Max-Age=0'); res.json({ ok: true });
}));

// Forgot password: creates a one-hour token. With no mail service configured, the link is written to the server log.
app.post('/api/forgot', h(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), u = (await q('SELECT id FROM users WHERE email=$1', [email])).rows[0];
  if (u) {
    const token = crypto.randomBytes(32).toString('hex');
    await q('INSERT INTO reset_tokens VALUES($1,$2,$3)', [sha(token), u.id, Date.now() + 36e5]);
    console.log(`[password reset] ${email}: ${(process.env.PUBLIC_URL || `${req.protocol}://${req.get('host')}`)}/?reset=${token}`);
  }
  res.json({ ok: true }); // same response whether or not the email exists
}));

app.post('/api/reset', h(async (req, res) => {
  if (!pwOk(req.body.password)) return bad(res, PWMSG);
  const t = (await q('SELECT user_id FROM reset_tokens WHERE token_hash=$1 AND expires_at>$2', [sha(String(req.body.token || '')), Date.now()])).rows[0];
  if (!t) return bad(res, 'This reset link is invalid or has expired.');
  await tx(async c => {
    await c.query('UPDATE users SET pw_hash=$1 WHERE id=$2', [hashPw(req.body.password), t.user_id]);
    await c.query('DELETE FROM reset_tokens WHERE user_id=$1', [t.user_id]);
    await c.query('DELETE FROM sessions WHERE user_id=$1', [t.user_id]);
  });
  res.json({ ok: true });
}));

app.get('/api/me', auth, h(async (req, res) => res.json(await getData(req.uid))));

app.put('/api/profile', auth, h(async (req, res) => {
  const name = String(req.body.name || '').trim();
  if (!name || name.length > 80) return bad(res, 'Enter a name up to 80 characters.');
  await q('UPDATE users SET name=$1 WHERE id=$2', [name, req.uid]); res.json({ ok: true });
}));

app.post('/api/password', auth, h(async (req, res) => {
  const u = (await q('SELECT pw_hash FROM users WHERE id=$1', [req.uid])).rows[0];
  if (!checkPw(String(req.body.current || ''), u.pw_hash)) return bad(res, 'Current password is incorrect.');
  if (!pwOk(req.body.password)) return bad(res, PWMSG);
  await q('UPDATE users SET pw_hash=$1 WHERE id=$2', [hashPw(req.body.password), req.uid]); res.json({ ok: true });
}));

// Create or update one month: salary, fixed rent and (when saved=true) the validated 100% split.
app.put('/api/months/:ym', auth, h(async (req, res) => {
  const ym = req.params.ym, b = req.body || {}, salary = b.salary, rent = b.rent;
  if (!YM.test(ym)) return bad(res, 'Invalid month.');
  if (!Number.isSafeInteger(salary) || salary <= 0) return bad(res, 'Enter a monthly salary above ₹0.');
  if (!Number.isSafeInteger(rent) || rent < 0 || rent > salary) return bad(res, 'PG rent must be between ₹0 and the monthly salary.');
  const pct = {};
  for (const c of OTH) { const v = Number((b.pct || {})[c] || 0); if (!Number.isFinite(v) || v < 0 || v > 100) return bad(res, 'Percentages must be between 0 and 100.'); pct[c] = v }
  let alloc = null;
  if (b.saved) { const r = calc(salary, rent, pct); if (!r.ok) return bad(res, `Allocation totals ${+r.total.toFixed(2)}%. It must be exactly 100%.`); alloc = r.alloc }
  await tx(async c => {
    await c.query(`INSERT INTO months(user_id,ym,salary,rent,saved) VALUES($1,$2,$3,$4,$5)
      ON CONFLICT(user_id,ym) DO UPDATE SET salary=EXCLUDED.salary,rent=EXCLUDED.rent,saved=EXCLUDED.saved,updated_at=now()`, [req.uid, ym, salary, rent, !!b.saved]);
    await c.query('DELETE FROM month_categories WHERE user_id=$1 AND ym=$2', [req.uid, ym]);
    const ins = (cat, p, a) => c.query('INSERT INTO month_categories VALUES($1,$2,$3,$4,$5)', [req.uid, ym, cat, p, a]);
    if (alloc) await ins('PG Rent', rent / salary * 100, rent);
    for (const cat of OTH) if (alloc || pct[cat]) await ins(cat, pct[cat], alloc ? alloc[cat] : null);
  });
  res.json({ ok: true });
}));

function expenseFrom(b) {
  const name = String(b.name || '').trim(), notes = String(b.notes || '').trim(), d = String(b.date || '');
  if (!name || name.length > 120) return { error: 'Enter a description up to 120 characters.' };
  if (!Number.isSafeInteger(b.amt) || b.amt <= 0 || b.amt > 1e11) return { error: 'Amount must be greater than ₹0.' };
  if (!SPEND.includes(b.cat)) return { error: 'Choose a valid category.' };
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d) || isNaN(Date.parse(d + 'T00:00:00Z')) || new Date(d + 'T00:00:00Z').toISOString().slice(0, 10) !== d) return { error: 'Pick a valid date.' };
  if (!PAY.includes(b.pay)) return { error: 'Choose a valid payment method.' };
  if (notes.length > 500) return { error: 'Notes can be up to 500 characters.' };
  return { v: [name, b.amt, b.cat, d, b.pay, notes] };
}
const idOk = v => /^\d{1,15}$/.test(String(v));
app.post('/api/expenses', auth, h(async (req, res) => {
  const r = expenseFrom(req.body || {}); if (r.error) return bad(res, r.error);
  const id = (await q('INSERT INTO expenses(user_id,name,amount,category,date,pay,notes) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id', [req.uid, ...r.v])).rows[0].id;
  res.json({ id });
}));
app.put('/api/expenses/:id', auth, h(async (req, res) => {
  const r = expenseFrom(req.body || {}); if (r.error) return bad(res, r.error);
  if (!idOk(req.params.id)) return bad(res, 'Expense not found.', 404);
  const n = (await q('UPDATE expenses SET name=$1,amount=$2,category=$3,date=$4,pay=$5,notes=$6 WHERE id=$7 AND user_id=$8', [...r.v, req.params.id, req.uid])).rowCount;
  n ? res.json({ ok: true }) : bad(res, 'Expense not found.', 404);
}));
app.delete('/api/expenses/:id', auth, h(async (req, res) => {
  if (!idOk(req.params.id)) return bad(res, 'Expense not found.', 404);
  const n = (await q('DELETE FROM expenses WHERE id=$1 AND user_id=$2', [req.params.id, req.uid])).rowCount;
  n ? res.json({ ok: true }) : bad(res, 'Expense not found.', 404);
}));

app.delete('/api/data', auth, h(async (req, res) => {
  await tx(async c => { await c.query('DELETE FROM months WHERE user_id=$1', [req.uid]); await c.query('DELETE FROM expenses WHERE user_id=$1', [req.uid]) });
  res.json({ ok: true });
}));

app.use('/api', (req, res) => bad(res, 'Not found.', 404));
app.use(express.static(path.join(__dirname, 'public'), { setHeaders: (res, f) => { if (f.endsWith('sw.js')) res.setHeader('Cache-Control', 'no-cache') } }));
initDb().then(() => app.listen(PORT, () => console.log(`Monthwise running on port ${PORT}`)))
  .catch(e => { console.error('Could not connect to the database:', e.message); process.exit(1) });
