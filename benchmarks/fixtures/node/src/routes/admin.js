// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const { exec } = require('child_process');
const router = require('express').Router();

router.post('/backup', (req, res) => {
  if (req.user.role !== 'admin') return res.sendStatus(403);
  exec(`tar czf /backups/${req.body.name}.tgz /srv/data`, (err) => res.json({ ok: !err }));
});
module.exports = router;
