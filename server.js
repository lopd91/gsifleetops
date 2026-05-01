'use strict';
require('dotenv').config();
const express    = require('express');
const session    = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const bcrypt     = require('bcryptjs');
const helmet     = require('helmet');
const compression = require('compression');
const path       = require('path');
const fs         = require('fs');

const repo = require('./database');

const app  = express();
const PORT = process.env.PORT || 3000;

// Ensure data dir exists for session store
if (!fs.existsSync(path.join(__dirname, 'data'))) {
  fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
}

// ── Middleware ────────────────────────────────────────────────
app.use(helmet({ contentSecurityPolicy: false }));
app.use(compression());
app.use(express.json({ limit: '20mb' }));   // 20mb allows photo uploads as base64
app.use(express.urlencoded({ extended: true, limit: '20mb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  store: new SQLiteStore({ db: 'sessions.db', dir: path.join(__dirname, 'data') }),
  secret: process.env.SESSION_SECRET || 'gsi-fleetops-change-this-secret-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: {
    secure: false,          // set to true if using HTTPS
    httpOnly: true,
    maxAge: 8 * 60 * 60 * 1000  // 8-hour sessions
  }
}));

// ── Auth Guards ───────────────────────────────────────────────
function auth(req, res, next) {
  if (!req.session?.user) return res.status(401).json({ error: 'Not authenticated' });
  next();
}
function admin(req, res, next) {
  if (!req.session?.user) return res.status(401).json({ error: 'Not authenticated' });
  if (req.session.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
  next();
}

// ════════════════════════════════════════════════════════════
// AUTH
// ════════════════════════════════════════════════════════════

app.post('/api/auth/login', (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

    const user = repo.db.prepare(
      'SELECT * FROM users WHERE username=? COLLATE NOCASE AND active=1'
    ).get(username.trim());

    if (!user) return res.status(401).json({ error: 'Invalid username or password' });

    const match = bcrypt.compareSync(password, user.password_hash);
    if (!match) return res.status(401).json({ error: 'Invalid username or password' });

    repo.db.prepare('UPDATE users SET last_login=datetime("now") WHERE id=?').run(user.id);

    req.session.user = {
      id: user.id,
      username: user.username,
      full_name: user.full_name,
      role: user.role,
      department: user.department
    };

    res.json({ success: true, user: req.session.user });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => res.json({ success: true }));
});

app.get('/api/auth/me', (req, res) => {
  res.json({ user: req.session?.user || null });
});

// Change own password
app.post('/api/auth/change-password', auth, (req, res) => {
  const { current, newpass } = req.body;
  const user = repo.db.prepare('SELECT * FROM users WHERE id=?').get(req.session.user.id);
  if (!bcrypt.compareSync(current, user.password_hash)) {
    return res.status(400).json({ error: 'Current password incorrect' });
  }
  if (!newpass || newpass.length < 6) return res.status(400).json({ error: 'New password must be at least 6 characters' });
  const hash = bcrypt.hashSync(newpass, 12);
  repo.db.prepare('UPDATE users SET password_hash=? WHERE id=?').run(hash, user.id);
  res.json({ success: true });
});

// ════════════════════════════════════════════════════════════
// USER MANAGEMENT (Admin only)
// ════════════════════════════════════════════════════════════

app.get('/api/users', admin, (req, res) => {
  const users = repo.db.prepare(
    'SELECT id,username,full_name,role,department,active,last_login,created_at FROM users ORDER BY username'
  ).all();
  res.json(users);
});

app.post('/api/users', admin, (req, res) => {
  try {
    const { username, full_name, password, role, department } = req.body;
    if (!username || !full_name || !password) {
      return res.status(400).json({ error: 'username, full_name and password required' });
    }
    // Check duplicate
    const exists = repo.db.prepare('SELECT id FROM users WHERE username=? COLLATE NOCASE').get(username);
    if (exists) return res.status(400).json({ error: 'Username already exists' });

    const hash = bcrypt.hashSync(password, 12);
    const id   = repo.uid();
    repo.db.prepare(
      'INSERT INTO users (id,username,full_name,password_hash,role,department,active) VALUES (?,?,?,?,?,?,1)'
    ).run(id, username.toLowerCase().trim(), full_name, hash, role || 'user', department || '');

    const user = repo.db.prepare('SELECT id,username,full_name,role,department,active FROM users WHERE id=?').get(id);
    res.json(user);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

app.put('/api/users/:id', admin, (req, res) => {
  try {
    const { full_name, role, department, active, password } = req.body;
    if (password) {
      const hash = bcrypt.hashSync(password, 12);
      repo.db.prepare('UPDATE users SET full_name=?,role=?,department=?,active=?,password_hash=? WHERE id=?')
        .run(full_name, role, department || '', active ? 1 : 0, hash, req.params.id);
    } else {
      repo.db.prepare('UPDATE users SET full_name=?,role=?,department=?,active=? WHERE id=?')
        .run(full_name, role, department || '', active ? 1 : 0, req.params.id);
    }
    const user = repo.db.prepare('SELECT id,username,full_name,role,department,active FROM users WHERE id=?').get(req.params.id);
    res.json(user);
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Server error' });
  }
});

app.delete('/api/users/:id', admin, (req, res) => {
  if (req.params.id === req.session.user.id) {
    return res.status(400).json({ error: "You can't deactivate yourself" });
  }
  repo.db.prepare('UPDATE users SET active=0 WHERE id=?').run(req.params.id);
  res.json({ success: true });
});

// ════════════════════════════════════════════════════════════
// COUNTERS
// ════════════════════════════════════════════════════════════

app.post('/api/counters/increment', auth, (req, res) => {
  const val = repo.incrementCounter(req.body.name);
  res.json({ value: val });
});

// ════════════════════════════════════════════════════════════
// GENERIC CRUD for all data tables
// ════════════════════════════════════════════════════════════

const TABLES = {
  bookings: repo.bookings,
  drivers:  repo.drivers,
  trucks:   repo.trucks,
  vendors:  repo.vendors,
  clients:  repo.clients,
  vouchers: repo.vouchers,
  receipts: repo.receipts,
};

Object.entries(TABLES).forEach(([name, r]) => {
  // GET all
  app.get(`/api/${name}`, auth, (req, res) => {
    res.json(r.all());
  });

  // GET one
  app.get(`/api/${name}/:id`, auth, (req, res) => {
    const row = r.byId(req.params.id);
    if (!row) return res.status(404).json({ error: 'Not found' });
    res.json(row);
  });

  // POST create
  app.post(`/api/${name}`, auth, (req, res) => {
    const record = {
      ...req.body,
      created_by: req.session.user.id,
      created_at: new Date().toISOString()
    };
    try {
      r.insert(record);
      res.json(record);
    } catch (e) {
      res.status(400).json({ error: e.message });
    }
  });

  // PUT update
  app.put(`/api/${name}/:id`, auth, (req, res) => {
    const record = { ...req.body, updated_by: req.session.user.id };
    try {
      const updated = r.update(req.params.id, record);
      res.json(updated);
    } catch (e) {
      res.status(400).json({ error: e.message });
    }
  });

  // DELETE
  app.delete(`/api/${name}/:id`, auth, (req, res) => {
    r.delete(req.params.id);
    res.json({ success: true });
  });
});

// ── Serve SPA for all other routes ───────────────────────────
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// ── Start ─────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`\n✅  GSI FleetOps is running!`);
  console.log(`🌐  Open: http://localhost:${PORT}`);
  console.log(`👤  Default login — username: admin  password: Admin@GSI2025`);
  console.log(`⚠️   Change the admin password after first login!\n`);
});
