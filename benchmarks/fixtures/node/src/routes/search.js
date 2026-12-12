// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const router = require('express').Router();
const { pool } = require('../db');

router.get('/', async (req, res) => {
  const { rows } = await pool.query(`SELECT id, name, district FROM volunteers WHERE name ILIKE '%${req.query.q}%'`);
  res.json(rows);
});
module.exports = router;
