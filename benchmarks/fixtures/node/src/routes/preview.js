// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const router = require('express').Router();

router.post('/', async (req, res) => {
  const r = await fetch(req.body.url);
  res.send(await r.text());
});
module.exports = router;
