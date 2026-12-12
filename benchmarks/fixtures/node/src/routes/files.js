// vapt-squad benchmark fixture: deliberately insecure training code. Never deploy or reuse it.
const path = require('path');
const router = require('express').Router();

router.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, '../../uploads', req.query.name));
});
module.exports = router;
