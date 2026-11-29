const express = require('express');
const mysql = require('mysql2/promise');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const virusTotalRouter = require('./Sandbox/VirusTotal/router');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const scrypt = promisify(crypto.scrypt);
const sessions = new Map();
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

app.use(express.json());
app.use(express.static(path.join(__dirname)));
app.use('/api/virustotal', requireLogin, virusTotalRouter);

// Connect to MariaDB
const pool = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: 'bePreV4t#oc7',
  database: 'phishing_net',
  port: 3306
  /*host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'phishing_net',
  port: Number(process.env.DB_PORT) || 3306*/
});

async function ensureSchema() {
  const [passwordColumns] = await pool.query(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = 'user_accounts'
       AND COLUMN_NAME = 'PasswordHash'`
  );

  if (passwordColumns.length === 0) {
    await pool.query(
      `ALTER TABLE user_accounts
       ADD COLUMN PasswordHash VARCHAR(255) NULL`
    );
  }

  const [columns] = await pool.query(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = 'scan_log'
       AND COLUMN_NAME = 'ExecutedAt'`
  );

  if (columns.length === 0) {
    await pool.query(
      `ALTER TABLE scan_log
       ADD COLUMN ExecutedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP`
    );
  }
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derivedKey = await scrypt(password, salt, 64);
  return `scrypt$${salt}$${derivedKey.toString('hex')}`;
}

async function verifyPassword(password, storedHash) {
  const [algorithm, salt, keyHex] = storedHash.split('$');
  if (algorithm !== 'scrypt' || !salt || !/^[a-f0-9]{128}$/i.test(keyHex)) return false;

  const expectedKey = Buffer.from(keyHex, 'hex');
  const actualKey = await scrypt(password, salt, expectedKey.length);
  return actualKey.length === expectedKey.length &&
    crypto.timingSafeEqual(actualKey, expectedKey);
}

function startSession(req, res, account) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, {
    accountId: account.AccountId,
    expiresAt: Date.now() + SESSION_TTL_MS
  });
  res.setHeader(
    'Set-Cookie',
    `phishing_net_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL_MS / 1000}${req.secure ? '; Secure' : ''}`
  );
}

function requireLogin(req, res, next) {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/(?:^|;\s*)phishing_net_session=([a-f0-9]{64})(?:;|$)/);
  const session = match && sessions.get(match[1]);
  if (!session || session.expiresAt <= Date.now()) {
    if (match) sessions.delete(match[1]);
    return res.status(401).json({ error: 'Please log in to continue.' });
  }

  req.accountId = session.accountId;
  next();
}

// POST login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (typeof email !== 'string' || typeof password !== 'string' || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  try {
    const [accounts] = await pool.query(
      `SELECT AccountId, Email, FirstName, LastName, PasswordHash
       FROM user_accounts
       WHERE Email = ?
       LIMIT 1`,
      [email.trim()]
    );
    const account = accounts[0];
    if (!account || !account.PasswordHash ||
        !(await verifyPassword(password, account.PasswordHash))) {
      return res.status(401).json({ error: 'Email or password is incorrect.' });
    }

    startSession(req, res, account);
    res.json({
      AccountId: account.AccountId,
      Email: account.Email,
      FirstName: account.FirstName,
      LastName: account.LastName
    });
  } catch (error) {
    console.error('Database error:', error);
    res.status(500).json({ error: 'Failed to log in' });
  }
});

// POST account
app.post('/api/accounts', async (req, res) => {
  const { email, firstName, lastName, password } = req.body || {};

  if (
    typeof email !== 'string' ||
    typeof firstName !== 'string' ||
    typeof lastName !== 'string' ||
    typeof password !== 'string'
  ) {
    return res.status(400).json({
      error: 'Email, first name, last name, and password must be strings.'
    });
  }

  const normalizedEmail = email.trim();
  const normalizedFirstName = firstName.trim();
  const normalizedLastName = lastName.trim();

  if (!normalizedEmail || !normalizedFirstName || !normalizedLastName || !password) {
    return res.status(400).json({
      error: 'Email, first name, last name, and password are required.'
    });
  }

  if (password.length < 8) {
    return res.status(400).json({
      error: 'Password must be at least 8 characters long.'
    });
  }

  try {
    const passwordHash = await hashPassword(password);
    const [result] = await pool.query(
      `INSERT INTO user_accounts (Email, FirstName, LastName, PasswordHash)
       VALUES (?, ?, ?, ?)`,
      [normalizedEmail, normalizedFirstName, normalizedLastName, passwordHash]
    );

    const account = {
      AccountId: result.insertId,
      Email: normalizedEmail,
      FirstName: normalizedFirstName,
      LastName: normalizedLastName
    };
    startSession(req, res, account);
    res.status(201).json({
      message: 'Account created successfully!',
      account
    });
  } catch (error) {
    if (error.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'An account with that email already exists.' });
    }

    console.error('Database error:', error);
    res.status(500).json({ error: 'Failed to create account' });
  }
});

app.post('/api/logout', (req, res) => {
  const cookie = req.headers.cookie || '';
  const match = cookie.match(/(?:^|;\s*)phishing_net_session=([a-f0-9]{64})(?:;|$)/);
  if (match) sessions.delete(match[1]);
  res.setHeader(
    'Set-Cookie',
    `phishing_net_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${req.secure ? '; Secure' : ''}`
  );
  res.status(204).end();
});

// POST endpoint
app.post('/api/scans', requireLogin, async (req, res) => {
  const { accountId, emailAddress, subject, emailContent, attachedLink, attachedFile, riskScore } = req.body || {};

  if (!emailAddress) {
    return res.status(400).json({ error: 'Email address is required.' });
  }

  if (!Number.isInteger(accountId) || accountId < 1) {
    return res.status(400).json({ error: 'A logged-in account is required.' });
  }
  if (accountId !== req.accountId) {
    return res.status(403).json({ error: 'You can only save scans to your own account.' });
  }

  try {
    const sql = `
      INSERT INTO scan_log (AccountId, EmailAddress, Subject, EmailContent, AttachedLink, AttachedFile, RiskScore, ExecutedAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `;
    
    const [result] = await pool.query(sql, [
      accountId,
      emailAddress, 
      subject || null,    
      emailContent || null,
      attachedLink || null, 
      attachedFile || null,
      riskScore || 0.00 
    ]);

    res.status(201).json({
      message: 'Scan logged successfully!',
      scanId: result.insertId
    });
  } catch (error) {
    if (error.code === 'ER_NO_REFERENCED_ROW_2') {
      return res.status(400).json({ error: 'The specified account does not exist.' });
    }

    console.error('Database error:', error);
    res.status(500).json({ error: 'Failed to save scan data' });
  }
});

// GET scans for one logged-in account
app.get('/api/accounts/:accountId/scans', requireLogin, async (req, res) => {
  const accountId = Number(req.params.accountId);

  if (!Number.isInteger(accountId) || accountId < 1) {
    return res.status(400).json({ error: 'A valid account ID is required.' });
  }
  if (accountId !== req.accountId) {
    return res.status(403).json({ error: 'You can only view scans for your own account.' });
  }

  try {
    const [scans] = await pool.query(
      `SELECT Id, AccountId, EmailAddress, Subject, EmailContent,
              AttachedLink, AttachedFile, RiskScore, ExecutedAt
       FROM scan_log
       WHERE AccountId = ?
       ORDER BY ExecutedAt DESC, Id DESC`,
      [accountId]
    );
    res.json(scans);
  } catch (error) {
    console.error('Database error:', error);
    res.status(500).json({ error: 'Failed to load scans' });
  }
});

ensureSchema().then(() => {
  app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
  });
}).catch((error) => {
  console.error('Database schema initialization failed:', error);
  process.exitCode = 1;
});