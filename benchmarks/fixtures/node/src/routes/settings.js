// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const router = require('express').Router();
const { deepMerge } = require('../utils/merge');
const settings = {};

router.post('/', (req, res) => {
  deepMerge(settings, JSON.parse(req.body.raw));
  res.json(settings);
});
module.exports = router;
