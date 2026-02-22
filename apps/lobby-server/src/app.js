require('dotenv').config();

const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const apiRouter = require('./routes/api');

const app = express();
const PORT = process.env.PORT || 8080;

app.use(cors({
  origin: process.env.GAME_SERVER_URL || 'http://localhost:3000',
  credentials: true,
}));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

app.use('/api', apiRouter);

app.listen(PORT, () => {
  console.log(`Lobby server is running on port ${PORT}`);
});