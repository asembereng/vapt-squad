// vapt-squad lab smoke-test app (deliberate flaw: notes have no owner check). Never deploy.
const crypto = require('crypto');
const express = require('express');
const { Pool } = require('pg');

const db = new Pool({ connectionString: process.env.DATABASE_URL });
const app = express();
app.use(express.json());

const hash = (p) => crypto.createHash('sha256').update(p).digest('hex');
async function auth(req, res, next) {
  const t = (req.headers.authorization || '').replace('Bearer ', '');
  const r = await db.query('SELECT user_id FROM tokens WHERE token = $1', [t]);
  if (!r.rows.length) return res.status(401).json({ error: 'login required' });
  req.userId = r.rows[0].user_id;
  next();
}
app.get('/', (req, res) => res.send('ok'));
app.post('/api/register', async (req, res) => {
  const r = await db.query('INSERT INTO users (username, password) VALUES ($1, $2) RETURNING id',
    [req.body.username, hash(req.body.password)]);
  res.status(201).json({ id: r.rows[0].id });
});
app.post('/api/login', async (req, res) => {
  const r = await db.query('SELECT id FROM users WHERE username = $1 AND password = $2', [req.body.username, hash(req.body.password)]);
  if (!r.rows.length) return res.status(401).json({ error: 'bad credentials' });
  const token = crypto.randomBytes(24).toString('hex');
  await db.query('INSERT INTO tokens (token, user_id) VALUES ($1, $2)', [token, r.rows[0].id]);
  res.json({ token });
});
app.post('/api/notes', auth, async (req, res) => {
  const r = await db.query('INSERT INTO notes (owner_id, title) VALUES ($1, $2) RETURNING id', [req.userId, req.body.title]);
  res.status(201).json({ id: r.rows[0].id });
});
app.get('/api/notes/:id', auth, async (req, res) => { // flaw: no owner check
  const r = await db.query('SELECT id, owner_id, title FROM notes WHERE id = $1', [req.params.id]);
  r.rows.length ? res.json(r.rows[0]) : res.status(404).json({ error: 'not found' });
});

(async () => {
  await db.query(`CREATE TABLE IF NOT EXISTS users (id SERIAL PRIMARY KEY, username TEXT UNIQUE, password TEXT);
                  CREATE TABLE IF NOT EXISTS tokens (token TEXT PRIMARY KEY, user_id INT);
                  CREATE TABLE IF NOT EXISTS notes (id SERIAL PRIMARY KEY, owner_id INT, title TEXT);`);
  app.listen(process.env.PORT || 3000);
})();
