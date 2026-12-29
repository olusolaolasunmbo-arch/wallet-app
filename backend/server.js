require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const { rateLimit } = require('express-rate-limit');

const app = express();
app.use(express.json());
app.use(express.static(__dirname + '/public'));

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  console.error('Missing JWT_SECRET in .env file');
  process.exit(1);
}

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  message: { error: 'Too many attempts, try again in 15 minutes' },
});
const db = new Database('wallet.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    balance REAL NOT NULL DEFAULT 0
  );
  CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    type TEXT NOT NULL,
    amount REAL NOT NULL,
    note TEXT,
    date TEXT NOT NULL
  );
`);

const addTransaction = db.prepare(
  'INSERT INTO transactions (user_id, type, amount, note, date) VALUES (?, ?, ?, ?, ?)'
);
db.exec(`
  CREATE TABLE IF NOT EXISTS payments (
    reference TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
  );
`);
db.exec(`
  CREATE TABLE IF NOT EXISTS payments (
    reference TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    amount REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
  );
`);

app.get('/', (req, res) => {
  res.json({ message: 'Wallet API is running' });
});

app.post('/signup', authLimiter, async (req, res) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password) {
    return res.status(400).json({ error: 'All fields are required' });
  }
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
  if (existing) {
    return res.status(409).json({ error: 'Email already registered' });
  }

  const passwordHash = await bcrypt.hash(password, 10);
  const result = db
    .prepare('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)')
    .run(name, email, passwordHash);

  res.status(201).json({
    message: 'Account created',
    user: { id: Number(result.lastInsertRowid), name, email, balance: 0 },
  });
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }

  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).json({ error: 'Invalid email or password' });
  }

  const token = jwt.sign({ id: user.id }, JWT_SECRET, { expiresIn: '1h' });
  res.json({ message: 'Login successful', token });
});

function requireAuth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.replace('Bearer ', '');

  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = db.prepare('SELECT * FROM users WHERE id = ?').get(payload.id);
    if (!req.user) return res.status(401).json({ error: 'User not found' });
    next();
  } catch (err) {
    res.status(401).json({ error: 'Please log in first' });
  }
}

app.get('/wallet', requireAuth, (req, res) => {
  res.json({ name: req.user.name, balance: req.user.balance });
});


app.post('/transfer', requireAuth, (req, res) => {
  const { toEmail } = req.body;
  const amount = Number(req.body.amount);

  if (!toEmail || !amount || amount <= 0) {
    return res.status(400).json({ error: 'Enter a recipient and a valid amount' });
  }

  const recipient = db.prepare('SELECT * FROM users WHERE email = ?').get(toEmail);
  if (!recipient) {
    return res.status(404).json({ error: 'Recipient not found' });
  }
  if (recipient.id === req.user.id) {
    return res.status(400).json({ error: 'You cannot send money to yourself' });
  }

  const sender = db.prepare('SELECT balance FROM users WHERE id = ?').get(req.user.id);
  if (sender.balance < amount) {
    return res.status(400).json({ error: 'Insufficient balance' });
  }

  const now = new Date().toISOString();
  const transfer = db.transaction(() => {
    db.prepare('UPDATE users SET balance = balance - ? WHERE id = ?').run(amount, req.user.id);
    db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(amount, recipient.id);
    addTransaction.run(req.user.id, 'debit', amount, `Sent to ${recipient.name}`, now);
    addTransaction.run(recipient.id, 'credit', amount, `Received from ${req.user.name}`, now);
  });
  transfer();

  const updated = db.prepare('SELECT balance FROM users WHERE id = ?').get(req.user.id);
  res.json({ message: `Sent ${amount} to ${recipient.name}`, balance: updated.balance });
});

app.get('/transactions', requireAuth, (req, res) => {
  const rows = db
    .prepare('SELECT type, amount, note, date FROM transactions WHERE user_id = ? ORDER BY id DESC')
    .all(req.user.id);
  res.json(rows);
});
const PAYSTACK_SECRET_KEY = process.env.PAYSTACK_SECRET_KEY;

app.post('/paystack/initialize', requireAuth, async (req, res) => {
  if (!PAYSTACK_SECRET_KEY) {
    return res.status(500).json({ error: 'Payments are not set up' });
  }
  const amount = Number(req.body.amount);
  if (!amount || amount < 100 || amount > 100000) {
    return res.status(400).json({ error: 'Enter an amount from 100 to 100,000' });
  }

  try {
    const response = await fetch('https://api.paystack.co/transaction/initialize', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${PAYSTACK_SECRET_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: req.user.email,
        amount: Math.round(amount * 100),
        callback_url: 'http://localhost:3000/wallet.html',
      }),
    });
    const result = await response.json();
    if (!response.ok || !result.status) {
      return res.status(502).json({ error: result.message || 'Could not start payment' });
    }

    db.prepare('INSERT INTO payments (reference, user_id, amount) VALUES (?, ?, ?)').run(
      result.data.reference,
      req.user.id,
      amount
    );
    res.json({ url: result.data.authorization_url });
  } catch (err) {
    res.status(502).json({ error: 'Could not reach Paystack' });
  }
});

app.get('/paystack/verify/:reference', requireAuth, async (req, res) => {
  const payment = db
    .prepare('SELECT * FROM payments WHERE reference = ? AND user_id = ?')
    .get(req.params.reference, req.user.id);
  if (!payment) return res.status(404).json({ error: 'Payment not found' });
  if (payment.status === 'credited') {
    return res.json({ message: 'Payment already added to your wallet' });
  }

  try {
    const response = await fetch(
      `https://api.paystack.co/transaction/verify/${encodeURIComponent(payment.reference)}`,
      { headers: { Authorization: `Bearer ${PAYSTACK_SECRET_KEY}` } }
    );
    const result = await response.json();
    const data = result.data;

    if (!response.ok || !data || data.status !== 'success' || data.amount !== Math.round(payment.amount * 100)) {
      return res.status(400).json({ error: 'Payment was not successful' });
    }

    const credit = db.transaction(() => {
      const claimed = db
        .prepare("UPDATE payments SET status = 'credited' WHERE reference = ? AND status = 'pending'")
        .run(payment.reference);
      if (claimed.changes === 0) return;
      db.prepare('UPDATE users SET balance = balance + ? WHERE id = ?').run(payment.amount, req.user.id);
      addTransaction.run(req.user.id, 'credit', payment.amount, 'Card payment (Paystack test)', new Date().toISOString());
    });
    credit();

    res.json({ message: 'Payment successful, wallet funded' });
  } catch (err) {
    res.status(502).json({ error: 'Could not verify payment' });
  }
});

app.listen(3000, () => {
  console.log('Server running on http://localhost:3000');
});