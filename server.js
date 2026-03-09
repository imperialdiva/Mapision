require('dotenv').config();
const express = require('express');
const { PrismaClient } = require('@prisma/client');
const { PrismaBetterSqlite3 } = require('@prisma/adapter-better-sqlite3');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const port = process.env.PORT || 3000;


const adapter = new PrismaBetterSqlite3({
  url: process.env.DATABASE_URL,  
});

const prisma = new PrismaClient({ adapter });

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));


const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Токен не предоставлен' });

  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: 'Неверный или просроченный токен' });
  }
};


app.get('/auth', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'auth.html'));
});


app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});


app.post('/register', async (req, res) => {
  const { email, password, name } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email и пароль обязательны' });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: {
        email,
        password: hashed,
        name: name?.trim() || email.split('@')[0],
      },
    });

    const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });

    res.json({
      token,
      user: { id: user.id, name: user.name },
      message: 'Аккаунт создан успешно',
    });
  } catch (err) {
    if (err.code === 'P2002') {
      return res.status(409).json({ error: 'Этот email уже зарегистрирован' });
    }
    console.error('Register error:', err);
    res.status(500).json({ error: 'Ошибка сервера при регистрации' });
  }
});


app.post('/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email и пароль обязательны' });
  }

  const user = await prisma.user.findUnique({ where: { email } });

  if (!user || !(await bcrypt.compare(password, user.password))) {
    return res.status(401).json({ error: 'Неверный email или пароль' });
  }

  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' });

  res.json({
    token,
    user: { id: user.id, name: user.name || email.split('@')[0] },
  });
});


app.post('/notes', authenticate, async (req, res) => {
  const { content, latitude, longitude } = req.body;
  if (!content?.trim() || latitude == null || longitude == null) {
    return res.status(400).json({ error: 'Текст заметки, широта и долгота обязательны' });
  }

  try {
    const note = await prisma.note.create({
      data: {
        content: content.trim(),
        latitude: parseFloat(latitude),
        longitude: parseFloat(longitude),
        userId: req.user.id,
      },
    });
    res.json(note);
  } catch (err) {
    console.error('Create note error:', err);
    res.status(500).json({ error: 'Не удалось сохранить заметку' });
  }
});

app.get('/notes', async (req, res) => {
  try {
    const notes = await prisma.note.findMany({
      include: {
        user: { select: { name: true } },
        comments: { include: { user: { select: { name: true } } } },
      },
      orderBy: { createdAt: 'desc' },
    });
    res.json(notes);
  } catch (err) {
    console.error('Fetch notes error:', err);
    res.status(500).json({ error: 'Не удалось загрузить заметки' });
  }
});


app.post('/comments', authenticate, async (req, res) => {
  const { content, noteId } = req.body;
  if (!content?.trim() || !noteId) {
    return res.status(400).json({ error: 'Текст комментария и ID заметки обязательны' });
  }

  try {
    const comment = await prisma.comment.create({
      data: {
        content: content.trim(),
        noteId: parseInt(noteId),
        userId: req.user.id,
      },
    });
    res.json(comment);
  } catch (err) {
    console.error('Add comment error:', err);
    res.status(500).json({ error: 'Не удалось добавить комментарий' });
  }
});


app.listen(port, () => {
  console.log(`\nСервер запущен на http://localhost:${port}`);
  console.log('   → Сначала попадёте на страницу входа/регистрации: http://localhost:3000/auth');
  console.log('   → После входа — карта: http://localhost:3000/');
  console.log('   → Для выхода — кнопка "Выйти" справа вверху на карте');
});