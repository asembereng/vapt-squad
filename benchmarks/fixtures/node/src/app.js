// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const express = require('express');
const jwt = require('jsonwebtoken');
const app = express();
app.use(express.json({ limit: '50mb' }));

const PUBLIC_KEY = process.env.JWT_PUBLIC_KEY;
app.use('/api', (req, res, next) => {
  try {
    req.user = jwt.verify((req.headers.authorization || '').replace('Bearer ', ''), PUBLIC_KEY);
    next();
  } catch (e) {
    res.status(401).json({ error: e.message });
  }
});

app.use('/api/users', require('./routes/users'));
app.use('/api/files', require('./routes/files'));
app.use('/api/search', require('./routes/search'));
app.use('/api/preview', require('./routes/preview'));
app.use('/api/admin', require('./routes/admin'));
app.use('/api/settings', require('./routes/settings'));
app.listen(3000);
