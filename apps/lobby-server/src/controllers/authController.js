require('dotenv').config();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const nodemailer = require('nodemailer');
const { createClient } = require('redis');

const { PrismaClient } = require('@prisma/client');
const { Pool } = require('pg');
const { PrismaPg } = require('@prisma/adapter-pg');

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
});
const adapter = new PrismaPg(pool);
const prisma = new PrismaClient({ adapter });

const transporter = nodemailer.createTransport({
  service: 'gmail',
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
});

const redisClient = createClient({
    url: process.env.REDIS_URL || 'redis://localhost:6379',
});

redisClient.on('error', (err) => console.error('Redis Client Error', err));

(async () => {
    await redisClient.connect();
})();

const ACCESS_SECRET = process.env.ACCESS_SECRET || 'dev-access-secret-key';
const REFRESH_SECRET = process.env.REFRESH_SECRET || 'dev-refresh-secret-key';

const generateAccessToken = (user) => {
    return jwt.sign(
        { userId: user.id, userEmail: user.email, userNickname: user.nickname }, 
        ACCESS_SECRET, 
        { expiresIn: '1h' });
}

const generateRefreshToken = (user) => {
    return jwt.sign(
        { userId: user.id }, 
        REFRESH_SECRET, 
        { expiresIn: '7d' });
}

exports.sendVerificationCode = async (req, res) => {
    try {
        const { email, type } = req.body;

        const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        if (!emailRegex.test(email)) {
            return res.status(400).json({ message: "Invalid email format." });
        }

        if (!email || type === undefined) {
            return res.status(400).json({ message: "Email and type are required." });
        }

        if (type === 0) { // 회원가입
            const existingUser = await prisma.user.findUnique({ where: { email } });
            if (existingUser && !existingUser.isDeleted) {
                return res.status(409).json({ message: "User already exists." });
            }
        } else if (type === 1) { // 비번 리셋
            const user = await prisma.user.findUnique({ where: { email } });
            if (!user || user.isDeleted) {
                console.log(`[Security] Password reset requested for non-existent email: ${email}`);
                return res.status(200).json({ message: "Verification code sent (if email exists)." });
            }
        } else if ( type === 2 ) { // 회원 탈퇴 
            
            // 미들웨어 없이 토큰 검사
            const authHeader = req.headers['authorization'];
            const token = authHeader && authHeader.split(' ')[1];

            if (!token) return res.status(401).json({ message: "Access token is missing." });
            
            let decoded;

            try {
                decoded = jwt.verify(token, ACCESS_SECRET);
                
                if (decoded.userEmail !== email) {
                     return res.status(403).json({ message: "Email mismatch." });
                }

            } catch (err) {
                return res.status(403).json({ message: "Invalid token." });
            }
            // 미들웨어 없이 토큰 검사

            const user = await prisma.user.findUnique({ where: { id: decoded.userId } });
            if (!user) {
                return res.status(404).json({ message: "User not found." });
            }
            
            if (email !== user.email) {
                return res.status(403).json({ message: "Email mismatch." });
            }
        }

        const verificationCode = Math.floor(100000 + Math.random() * 900000).toString();
        const redisKey = `verify:${email}:${type}`;

        await transporter.sendMail({
            from: process.env.EMAIL_USER,
            to: email,
            subject: `[Switch] Verification Code: ${verificationCode}`,
            text: `Your verification code is ${verificationCode}. It will expire in 5 minutes. If you did not request this, please ignore this email.`
        });

        await redisClient.setEx(redisKey, 300, verificationCode);
        return res.status(200).json({ message: "Verification code sent." });

    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
}

exports.register = async (req, res) => {
    try {
        const { email, nickname, password, code } = req.body;

        const redisKey = `verify:${email}:0`;
        const storedCode = await redisClient.get(redisKey);

        if (!storedCode || storedCode !== code) {
            return res.status(400).json({ message: "Invalid or expired verification code." });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        await prisma.$transaction(async (tx) => {
            const newUser = await tx.user.create({
                data: {
                    email,
                    nickname,
                    password: hashedPassword,
                    isDeleted: false
                }
            });
            const newUserStat = await tx.userStat.create({
                data: { 
                    userId: newUser.id 
                }
            });
        });

        await redisClient.del(redisKey);
        return res.status(201).json({ message: "User registered successfully." });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
}

exports.login = async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await prisma.user.findUnique({ where: { email}});
        if (!user) {
            return res.status(401).json({ message: "Invalid credentials." });
        }

        if (user.isDeleted) {
            return res.status(403).json({ message: "This account has been deleted." });
        }

        const passwordMatch = await bcrypt.compare(password, user.password);
        if (!passwordMatch) {
            return res.status(401).json({ message: "Invalid credentials." });
        }

        const accessToken = generateAccessToken(user);
        const refreshToken = generateRefreshToken(user);

        const ONE_HOUR = 3600 * 1000;
        const aTexpiredAt = Date.now() + ONE_HOUR; // 1시간 후

        const rTexpiredAt = new Date();
        rTexpiredAt.setDate(rTexpiredAt.getDate() + 7); // 7일 후

        await prisma.refreshToken.upsert({
            where: { userId: user.id },
            update: { token: refreshToken, expiresAt: rTexpiredAt },
            create: { userId: user.id, token: refreshToken, expiresAt: rTexpiredAt }
        });

        res.cookie('refreshToken', refreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production', // 배포 시 true
            maxAge: 7 * 24 * 60 * 60 * 1000 // 7일
        });

        return res.json({
            message: "Login successful",
            accessToken,
            aTexpiredAt,
            user: {
                id: user.id,
                email: user.email,
                nickname: user.nickname
            }
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
}

exports.refreshToken = async (req, res) => {
    try {
        const oldRefreshToken = req.cookies.refreshToken;
        if (!oldRefreshToken) {
            return res.status(401).json({ message: "No refresh token provided." });
        }

        const storedToken = await prisma.refreshToken.findUnique({ 
            where: { token: oldRefreshToken },
            include: {user: true}
        });

        if (!storedToken) {
            res.clearCookie('refreshToken');
            return res.status(403).json({ message: "Invalid refresh token." });
        }

        if (new Date() > storedToken.expiresAt) {
            await prisma.refreshToken.delete({
                where: { userId: storedToken.userId }
            })

            res.clearCookie('refreshToken');
            return res.status(401).json({ message: "Refresh token expired." });
        }

        const newAccessToken = generateAccessToken(storedToken.user);
        const newRefreshToken = generateRefreshToken(storedToken.user);

        const ONE_HOUR = 3600 * 1000;
        const newATexpiredAt = Date.now() + ONE_HOUR; // 1시간 후

        const newRTexpiredAt = new Date();
        newRTexpiredAt.setDate(newRTexpiredAt.getDate() + 7); // 7일 후

        await prisma.refreshToken.update({
            where: { userId: storedToken.userId },
            data: { token: newRefreshToken, expiresAt: newRTexpiredAt }
        });

        res.cookie('refreshToken', newRefreshToken, {
            httpOnly: true,
            secure: process.env.NODE_ENV === 'production',
            maxAge: 7 * 24 * 60 * 60 * 1000
        });

        return res.json({
            accessToken: newAccessToken,
            aTexpiredAt: newATexpiredAt
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
};

exports.logout = async (req, res) => {
  try {
    const refreshToken = req.cookies.refreshToken;
    if (refreshToken) {
      await prisma.refreshToken.deleteMany({
        where: { token: refreshToken }
      });
    }

    res.clearCookie('refreshToken');
    return res.status(200).json({ message: "Logged out successfully." });

  } catch (error) {
    console.error(error);
    return res.status(500).json({ message: "Internal server error" });
  }
};

exports.changePassword = async (req, res) => {
    try {
        const { currentPassword, newPassword } = req.body;

        const userId = req.user.userId;

        const user = await prisma.user.findUnique({
            where: { id: userId } 
        });
        
        if (!user) {
            return res.status(404).json({ message: "User not found." });
        }

        const passwordMatch = await bcrypt.compare(currentPassword, user.password);
        if (!passwordMatch) {
            return res.status(401).json({ message: "Incorrect old password." });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);

        await prisma.user.update({
            where: { id: userId },
            data: { password: hashedPassword }
        });

        return res.status(200).json({ message: "Password changed successfully." });

    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
}

exports.resetPassword = async (req, res) => {
    try {
        const { email, newPassword, code } = req.body;

        const redisKey = `verify:${email}:1`;
        const storedCode = await redisClient.get(redisKey);

        if (!storedCode || storedCode !== code) {
            return res.status(400).json({ message: "Invalid or expired verification code." });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);

        await prisma.user.update({
            where: { email },
            data: { password: hashedPassword }
        });

        await redisClient.del(redisKey);
        return res.status(200).json({ message: "Password reset successfully." });
    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
};

exports.deleteAccount = async (req, res) => {
    try {
        const { password, code  } = req.body;
        const userId = req.user.userId;

        const user = await prisma.user.findUnique({ 
            where: { id: userId } 
        });

        if (!user) {
            return res.status(404).json({ message: "User not found." })
        };

        const passwordMatch = await bcrypt.compare(password, user.password);

        if (!passwordMatch) { 
            return res.status(401).json({ message: "Incorrect password." });
        }

        const redisKey = `verify:${user.email}:2`;
        const storedCode = await redisClient.get(redisKey);

        if (!storedCode || storedCode !== code) {
            return res.status(400).json({ message: "Invalid or expired verification code." });
        }

        await prisma.$transaction([
            prisma.user.update({
                where: { id: userId },
                data: { isDeleted: true}
            }),
            prisma.refreshToken.deleteMany({
                where: { userId: userId }
            })
        ]);

        res.clearCookie('refreshToken');
        await redisClient.del(redisKey);

        return res.status(200).json({ message: "Account deleted successfully." });

    } catch (error) {
        console.error(error);
        res.status(500).json({ message: 'Internal server error' });
    }
}