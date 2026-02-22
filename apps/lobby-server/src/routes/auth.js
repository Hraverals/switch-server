const express = require('express');
const router = express.Router();
const authController = require('../controllers/authController');
const { verifyToken } = require('../services/authMiddleware');

router.post('/send-code', authController.sendVerificationCode);

router.post('/register', authController.register);

router.post('/login', authController.login);

router.post('/refresh-token', authController.refreshToken);

router.post('/logout', verifyToken, authController.logout);

router.post('/change-password', verifyToken, authController.changePassword);

router.post('/reset-password', authController.resetPassword);

router.post('/delete-account', verifyToken, authController.deleteAccount);

module.exports = router;