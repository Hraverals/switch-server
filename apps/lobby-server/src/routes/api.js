const express = require('express');
const router = express.Router();

const authRouter = require('./auth');
const roomRouter = require('./room');

router.use('/auth', authRouter);

// router.use('/rooms', roomRouter);

module.exports = router;