const express = require('express');
const cookieParser = require('cookie-parser');
const { OAuth2Client } = require('google-auth-library');
const mongoose = require('mongoose');
const crypto = require('crypto');

const app = express();

const CLIENT_ID = process.env.CLIENT_ID || 'YOUR_CLIENT_ID.apps.googleusercontent.com';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || 'YOUR_ADMIN_EMAIL@gmail.com';
const MONGODB_URI = process.env.MONGODB_URI || 'YOUR_MONGODB_URI';
const SESSION_DURATION_MS = 7 * 24 * 60 * 60 * 1000;
const PORT = process.env.PORT || 3000;

const googleClient = new OAuth2Client(CLIENT_ID);

app.use(express.json());
app.use(cookieParser());
app.use(express.static('public'));

/* ---------- قاعدة البيانات ---------- */
const SessionSchema = new mongoose.Schema({
  sid: { type: String, unique: true, required: true },
  email: String,
  name: String,
  picture: String,
  googleId: String,
  createdAt: { type: Number, default: Date.now },
  expiresAt: Number,
  giftClaimed: { type: Boolean, default: false }
});
const Session = mongoose.model('Session', SessionSchema);

async function cleanExpired() {
  await Session.deleteMany({ expiresAt: { $lt: Date.now() } });
}

function isAdminEmail(e) {
  return typeof e === 'string' && e.toLowerCase() === ADMIN_EMAIL.toLowerCase();
}

async function requireAdmin(req, res, next) {
  const sid = req.cookies.sid;
  if (!sid) return res.status(401).json({ error: 'غير مسجَّل' });
  await cleanExpired();
  const session = await Session.findOne({ sid });
  if (!session) return res.status(401).json({ error: 'الجلسة منتهية' });
  if (!isAdminEmail(session.email)) return res.status(403).json({ error: 'للمدير فقط' });
  req.adminSession = session;
  req.adminSid = sid;
  next();
}

/* ---------- تسجيل الدخول ---------- */
app.post('/api/auth/google', async (req, res) => {
  const { idToken } = req.body || {};
  if (!idToken) return res.status(400).json({ error: 'no token' });
  try {
    const ticket = await googleClient.verifyIdToken({ idToken, audience: CLIENT_ID });
    const p = ticket.getPayload();
    const sid = crypto.randomBytes(32).toString('hex');
    await cleanExpired();
    await Session.create({
      sid,
      email: p.email,
      name: p.name,
      picture: p.picture,
      googleId: p.sub,
      expiresAt: Date.now() + SESSION_DURATION_MS,
      giftClaimed: false
    });
    res.cookie('sid', sid, {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      maxAge: SESSION_DURATION_MS
    });
    res.json({
      ok: true,
      user: {
        email: p.email,
        name: p.name,
        picture: p.picture,
        isAdmin: isAdminEmail(p.email),
        giftClaimed: false
      }
    });
  } catch (e) {
    res.status(401).json({ error: 'bad token' });
  }
});

app.get('/api/me', async (req, res) => {
  const sid = req.cookies.sid;
  if (!sid) return res.status(401).json({ error: 'not logged in' });
  await cleanExpired();
  const s = await Session.findOne({ sid });
  if (!s) return res.status(401).json({ error: 'expired' });
  res.json({
    email: s.email,
    name: s.name,
    picture: s.picture,
    isAdmin: isAdminEmail(s.email),
    giftClaimed: s.giftClaimed === true
  });
});

app.post('/api/claim-gift', async (req, res) => {
  const sid = req.cookies.sid;
  if (!sid) return res.status(401).json({ error: 'not logged in' });
  const s = await Session.findOne({ sid });
  if (!s) return res.status(401).json({ error: 'expired' });
  s.giftClaimed = true;
  await s.save();
  res.json({ ok: true });
});

app.post('/api/logout', async (req, res) => {
  const sid = req.cookies.sid;
  if (sid) await Session.deleteOne({ sid });
  res.clearCookie('sid');
  res.json({ ok: true });
});

/* ---------- لوحة المدير ---------- */
app.get('/api/admin/sessions', requireAdmin, async (req, res) => {
  await cleanExpired();
  const sessions = await Session.find({});
  const list = sessions.map(s => ({
    sid: s.sid,
    email: s.email,
    name: s.name,
    picture: s.picture,
    createdAt: s.createdAt,
    expiresAt: s.expiresAt,
    giftClaimed: s.giftClaimed === true,
    isCurrent: s.sid === req.adminSid
  }));
  res.json({ count: list.length, sessions: list });
});

app.delete('/api/admin/sessions/:sid', requireAdmin, async (req, res) => {
  const result = await Session.deleteOne({ sid: req.params.sid });
  if (result.deletedCount === 0) return res.status(404).json({ error: 'not found' });
  res.json({ ok: true });
});

/* ---------- تشغيل ---------- */
mongoose.connect(MONGODB_URI)
  .then(() => {
    console.log('✅ متصل بقاعدة البيانات');
    app.listen(PORT, '0.0.0.0', () => {
      console.log('✅ http://localhost:' + PORT);
    });
  })
  .catch(err => {
    console.error('❌ خطأ:', err.message);
    process.exit(1);
  });
