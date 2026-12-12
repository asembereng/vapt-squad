// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const router = require('express').Router();
const db = require('../db');

router.patch('/:id', async (req, res) => {
  if (req.user.sub !== req.params.id) return res.sendStatus(403);
  const user = await db.findUser(req.params.id);
  Object.assign(user, req.body);
  await db.saveUser(user);
  res.json(user);
});
module.exports = router;
