require('dotenv').config();
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const multer = require('multer');
const slugify = require('slugify');
const Database = require('better-sqlite3');
const path = require('path');
const fs = require('fs');

const app = express();
const db = new Database('library.sqlite');

const SITE_NAME = process.env.SITE_NAME || 'Perpustakaan Digital';
const SITE_SUBTITLE = process.env.SITE_SUBTITLE || '';

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
  secret: process.env.SESSION_SECRET || 'secret',
  resave: false,
  saveUninitialized: false
}));

app.use(express.urlencoded({ extended: true }));

// Setup DB
db.prepare('CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT)').run();
db.prepare('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, title TEXT, author TEXT, filename TEXT)').run();

// Buat admin default jika belum ada
const adminExists = db.prepare('SELECT * FROM admins LIMIT 1').get();
if (!adminExists) {
  const hash = bcrypt.hashSync(process.env.ADMIN_DEFAULT_PASS || 'admin123', 10);
  db.prepare('INSERT INTO admins (username, password) VALUES (?, ?)').run(process.env.ADMIN_DEFAULT_USER || 'admin', hash);
}

// Middleware cek admin
function requireAdmin(req, res, next) {
  if (req.session && req.session.isAdmin) return next();
  res.redirect('/login');
}

// Login
app.get('/login', (req, res) => {
  res.render('login', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  const admin = db.prepare('SELECT * FROM admins WHERE username = ?').get(username);
  if (admin && bcrypt.compareSync(password, admin.password)) {
    req.session.isAdmin = true;
    res.redirect('/items');
  } else {
    res.render('login', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, error: 'Username atau password salah' });
  }
});

app.get('/logout', (req, res) => {
  req.session.destroy(() => res.redirect('/login'));
});

// Tambah admin
app.get('/admins/new', requireAdmin, (req, res) => {
  res.render('admin_new', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, error: null });
});

app.post('/admins/new', requireAdmin, (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.render('admin_new', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, error: 'Lengkapi semua field' });
  try {
    const hash = bcrypt.hashSync(password, 10);
    db.prepare('INSERT INTO admins (username, password) VALUES (?, ?)').run(username, hash);
    res.redirect('/items');
  } catch {
    res.render('admin_new', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, error: 'Username sudah ada' });
  }
});

// Upload
const upload = multer({ dest: path.join(__dirname, 'uploads') });

// Koleksi
app.get('/items', requireAdmin, (req, res) => {
  const items = db.prepare('SELECT * FROM items').all();
  res.render('items', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, items });
});

app.get('/items/new', requireAdmin, (req, res) => {
  res.render('item_form', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, formTitle: 'Tambah Koleksi', item: null });
});

app.post('/items/new', requireAdmin, upload.single('file'), (req, res) => {
  const { title, author } = req.body;
  const file = req.file ? req.file.filename : null;
  db.prepare('INSERT INTO items (title, author, filename) VALUES (?, ?, ?)').run(title, author, file);
  res.redirect('/items');
});

app.get('/items/edit/:id', requireAdmin, (req, res) => {
  const item = db.prepare('SELECT * FROM items WHERE id = ?').get(req.params.id);
  res.render('item_form', { siteName: SITE_NAME, siteSubtitle: SITE_SUBTITLE, formTitle: 'Edit Koleksi', item });
});

app.post('/items/edit/:id', requireAdmin, upload.single('file'), (req, res) => {
  const { title, author } = req.body;
  const file = req.file ? req.file.filename : db.prepare('SELECT filename FROM items WHERE id = ?').get(req.params.id).filename;
  db.prepare('UPDATE items SET title = ?, author = ?, filename = ? WHERE id = ?').run(title, author, file, req.params.id);
  res.redirect('/items');
});

app.get('/items/delete/:id', requireAdmin, (req, res) => {
  db.prepare('DELETE FROM items WHERE id = ?').run(req.params.id);
  res.redirect('/items');
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server berjalan di http://localhost:${PORT}`));
