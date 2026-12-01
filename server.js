const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const USERS_FILE = path.join(__dirname, 'users.json');

app.use(express.json());

// Login sessions
app.use(session({
  secret: process.env.SESSION_SECRET || 'replace-this-with-a-long-random-secret',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production'
  }
}));

function getUsers() {
  if (!fs.existsSync(USERS_FILE)) {
    fs.writeFileSync(USERS_FILE, '[]', 'utf8');
  }

  const data = fs.readFileSync(USERS_FILE, 'utf8');
  return data.trim() ? JSON.parse(data) : [];
}

function saveUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), 'utf8');
}

// SIGN-UP
app.post('/signup', async (req, res) => {
  try {
    const username = req.headers['x-username'] || req.body?.username;
    const password = req.headers['x-password'] || req.body?.password;

    if (!username || !password) {
      return res.status(400).json({
        message: 'Please enter both a username and password.'
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        message: 'Password must be at least 6 characters long.'
      });
    }

    const users = getUsers();

    if (users.find(user => user.username === username)) {
      return res.status(400).json({
        message: 'That username is already taken!'
      });
    }

    const hashedPassword = await bcrypt.hash(password, 10);
    users.push({ username, password: hashedPassword });
    saveUsers(users);

    return res.json({
      message: 'Account created! You can now log in below.'
    });
  } catch (error) {
    console.error('Signup error:', error);
    return res.status(500).json({ message: 'Something went wrong while creating your account.' });
  }
});

// LOG-IN
app.post('/login', async (req, res) => {
  try {
    const username = req.headers['x-username'] || req.body?.username;
    const password = req.headers['x-password'] || req.body?.password;

    if (!username || !password) {
      return res.status(400).json({
        message: 'Please enter both a username and password.'
      });
    }

    const users = getUsers();
    const user = users.find(item => item.username === username);

    if (user && await bcrypt.compare(password, user.password)) {
      req.session.user = user.username;
      return res.json({ redirect: '/home.html' });
    }

    return res.status(401).json({
      message: 'Wrong username or password!'
    });
  } catch (error) {
    console.error('Login error:', error);
    return res.status(500).json({ message: 'Something went wrong while logging in.' });
  }
});

// Optional protected dashboard route
app.get('/dashboard', (req, res) => {
  if (!req.session.user) {
    return res.redirect('/index.html');
  }

  res.send(`
    <h1>Welcome, ${req.session.user}!</h1>
    <p>You are logged in.</p>
    <a href="/logout">Log Out</a>
  `);
});

// LOG-OUT
app.get('/logout', (req, res) => {
  req.session.destroy(error => {
    if (error) {
      console.error('Logout error:', error);
      return res.status(500).send('Could not log out. Please try again.');
    }

    res.clearCookie('connect.sid');
    res.redirect('/index.html');
  });
});

// Serve the website files. Visiting http://localhost:3000/ opens home.html.
app.use(express.static(__dirname, { index: 'home.html' }));

app.listen(PORT, () => {
  console.log(`The Maker's Paradise is running at http://localhost:${PORT}`);
});
