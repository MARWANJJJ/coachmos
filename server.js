require('dotenv').config();
const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;

// 🧠 إعداد الاتصال بقاعدة البيانات Neon
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
});

const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'password';
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || '';
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-to-a-secret';

app.use(cors());
app.use(express.json({ limit: '50mb' }));
app.use(express.urlencoded({ limit: '50mb' }));
app.use(helmet());
app.set('trust proxy', 1);

// 🧱 إنشاء الجداول لو مش موجودة
(async () => {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        email TEXT UNIQUE NOT NULL,
        name TEXT,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        created_at TIMESTAMP DEFAULT NOW()
      );
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS subscriptions (
        id SERIAL PRIMARY KEY,
        email TEXT,
        full_name TEXT,
        phone TEXT,
        package TEXT,
        duration TEXT,
        price TEXT,
        training_days TEXT,
        weight TEXT,
        goal TEXT,
        injuries TEXT,
        body_photo BYTEA,
        transaction_id TEXT,
        transaction_photo BYTEA,
        status TEXT DEFAULT 'pending',
        created_at TIMESTAMP DEFAULT NOW(),
        updated_at TIMESTAMP
      );
    `);

    console.log('✅ جداول قاعدة البيانات جاهزة');
  } catch (err) {
    console.error('❌ خطأ في إنشاء الجداول:', err);
  }
})();

// 📌 Rate Limiter
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 6,
  message: { ok: false, message: 'محاولات دخول كثيرة، حاول لاحقاً' },
});

// 🧩 Middleware للتحقق من التوكن
function requireAuth(req, res, next) {
  const auth = req.headers.authorization || '';
  const parts = auth.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return res.status(401).json({ ok: false, message: 'missing token' });
  }
  try {
    const payload = jwt.verify(parts[1], JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ ok: false, message: 'invalid token' });
  }
}

// 🧾 إنشاء اشتراك جديد
app.post('/api/subscriptions', async (req, res) => {
  const { 
    email, 
    fullName, 
    phone,
    package: pkg, 
    duration, 
    price,
    trainingDays,
    weight,
    goal,
    injuries,
    bodyPhoto,
    transactionId,
    transactionPhoto
  } = req.body;

  try {
    const result = await pool.query(
      `INSERT INTO subscriptions (
        email, full_name, phone, package, duration, price, 
        training_days, weight, goal, injuries, body_photo, 
        transaction_id, transaction_photo
      ) 
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) 
       RETURNING *`,
      [
        email, fullName, phone, pkg, duration, price,
        trainingDays, weight, goal, injuries,
        bodyPhoto ? Buffer.from(bodyPhoto.split(',')[1], 'base64') : null,
        transactionId,
        transactionPhoto ? Buffer.from(transactionPhoto.split(',')[1], 'base64') : null
      ]
    );

    res.status(201).json({ ok: true, entry: result.rows[0] });
  } catch (err) {
    console.error('Insert error:', err);
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 🧾 عرض الاشتراكات الخاصة بالمستخدم
app.get('/api/subscriptions/me', requireAuth, async (req, res) => {
  const email = req.user.email;
  try {
    const result = await pool.query(
      `SELECT id, email, full_name, phone, package, duration, price, 
              training_days, weight, goal, injuries, status, created_at 
       FROM subscriptions WHERE email = $1 ORDER BY created_at DESC`,
      [email]
    );
    res.json({ ok: true, list: result.rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 🧑‍💻 عرض كل الاشتراكات (أدمن فقط)
app.get('/api/subscriptions', requireAuth, async (req, res) => {
  const payload = req.user || {};
  if (!(payload.username === ADMIN_USER || payload.role === 'admin')) {
    return res.status(403).json({ ok: false, message: 'forbidden' });
  }

  try {
    const result = await pool.query(
      `SELECT id, email, full_name, phone, package, duration, price, 
              training_days, weight, goal, injuries, transaction_id, status, created_at 
       FROM subscriptions ORDER BY created_at DESC`
    );
    res.json({ ok: true, list: result.rows });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 📸 عرض صورة الجسم
app.get('/api/subscriptions/:id/body-photo', async (req, res) => {
  const id = req.params.id;
  try {
    const result = await pool.query(
      `SELECT body_photo FROM subscriptions WHERE id = $1`,
      [id]
    );
    if (result.rows[0]?.body_photo) {
      res.setHeader('Content-Type', 'image/jpeg');
      res.send(result.rows[0].body_photo);
    } else {
      res.status(404).json({ ok: false, message: 'صورة غير موجودة' });
    }
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 📸 عرض صورة التحويل
app.get('/api/subscriptions/:id/transfer-photo', async (req, res) => {
  const id = req.params.id;
  try {
    const result = await pool.query(
      `SELECT transaction_photo FROM subscriptions WHERE id = $1`,
      [id]
    );
    if (result.rows[0]?.transaction_photo) {
      res.setHeader('Content-Type', 'image/jpeg');
      res.send(result.rows[0].transaction_photo);
    } else {
      res.status(404).json({ ok: false, message: 'صورة غير موجودة' });
    }
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// ✅ تحديث حالة اشتراك (أدمن)
app.post('/api/subscriptions/:id/status', requireAuth, async (req, res) => {
  const id = req.params.id;
  const { status } = req.body;
  const payload = req.user || {};

  if (!(payload.username === ADMIN_USER || payload.role === 'admin')) {
    return res.status(403).json({ ok: false, message: 'forbidden' });
  }

  if (!['pending', 'accepted', 'rejected'].includes(status)) {
    return res.status(400).json({ ok: false, message: 'invalid status' });
  }

  try {
    const result = await pool.query(
      `UPDATE subscriptions SET status = $1, updated_at = NOW() WHERE id = $2 RETURNING *`,
      [status, id]
    );
    res.json({ ok: true, entry: result.rows[0] });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 🧍 تسجيل مستخدم جديد
app.post('/api/users/register', async (req, res) => {
  const { email, password, name } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ ok: false, message: 'البريد الإلكتروني وكلمة المرور مطلوبة' });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    const role = (ADMIN_EMAIL && email.toLowerCase() === ADMIN_EMAIL.toLowerCase()) ? 'admin' : 'user';
    const result = await pool.query(
      `INSERT INTO users (email, name, password, role) VALUES ($1, $2, $3, $4) RETURNING *`,
      [email, name, hashed, role]
    );
    const user = result.rows[0];
    const token = jwt.sign({ email: user.email, id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '12h' });
    res.status(201).json({ ok: true, token });
  } catch (err) {
    if (err.code === '23505') {
      return res.status(409).json({ ok: false, message: 'البريد الإلكتروني مسجل بالفعل' });
    }
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 🔐 تسجيل دخول مستخدم
app.post('/api/users/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ ok: false, message: 'البريد الإلكتروني وكلمة المرور مطلوبة' });
  }

  try {
    const result = await pool.query(`SELECT * FROM users WHERE email = $1`, [email]);
    const user = result.rows[0];
    if (!user) {
      return res.status(401).json({ ok: false, message: 'بيانات دخول غير صحيحة' });
    }

    const ok = await bcrypt.compare(password, user.password);
    if (!ok) {
      return res.status(401).json({ ok: false, message: 'بيانات دخول غير صحيحة' });
    }

    const token = jwt.sign({ email: user.email, id: user.id, role: user.role, name: user.name }, JWT_SECRET, { expiresIn: '12h' });
    res.json({ ok: true, token });
  } catch (err) {
    res.status(500).json({ ok: false, message: 'خطأ في قاعدة البيانات' });
  }
});

// 🔑 دخول أدمن
app.post('/api/auth/login', authLimiter, (req, res) => {
  const { username, password } = req.body || {};
  
  // التحقق من اسم المستخدم وكلمة المرور
  if (username === ADMIN_USER && password === ADMIN_PASS) {
    const token = jwt.sign({ username, role: 'admin' }, JWT_SECRET, { expiresIn: '12h' });
    return res.json({ ok: true, token });
  }
  
  res.status(401).json({ ok: false, message: 'بيانات دخول غير صحيحة' });
});

// 🩺 اختبار السيرفر
app.get('/api/ping', (req, res) => res.json({ ok: true, message: 'Server is running' }));

// 🚀 تشغيل السيرفر
app.listen(PORT, () => console.log(`✅ السيرفر يعمل على http://localhost:${PORT}`));