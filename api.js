const express = require('express');
const mysql = require('mysql2/promise');
const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const readline = require('readline');
const virusTotalRouter = require('./Sandbox/VirusTotal/router');
const urlScanRouter = require('./Sandbox/URLScan/router');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const MODEL_SERVICE_URL = (process.env.MODEL_SERVICE_URL || 'http://localhost:8000')
  .replace(/\/+$/, '');
const scrypt = promisify(crypto.scrypt);
const sessions = new Map();
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;

app.use(express.json());
app.use(express.static(path.join(__dirname)));
app.use('/api/virustotal', requireLogin, virusTotalRouter);
app.use('/api/urlscan', requireLogin, urlScanRouter);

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

  const [urlScanColumns] = await pool.query(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = 'scan_log'
       AND COLUMN_NAME = 'URLScanResults'`
  );

  if (urlScanColumns.length === 0) {
    await pool.query(
      `ALTER TABLE scan_log
       ADD COLUMN URLScanResults MEDIUMTEXT NULL`
    );
  }

  const [aiVerdictColumns] = await pool.query(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = 'scan_log'
       AND COLUMN_NAME = 'PhishingAIVerdict'`
  );

  if (aiVerdictColumns.length === 0) {
    await pool.query(
      `ALTER TABLE scan_log
       ADD COLUMN PhishingAIVerdict VARCHAR(20) NULL`
    );
  }

  const [aiScoreColumns] = await pool.query(
    `SELECT COLUMN_NAME
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = DATABASE()
       AND TABLE_NAME = 'scan_log'
       AND COLUMN_NAME = 'PhishingAIScore'`
  );

  if (aiScoreColumns.length === 0) {
    await pool.query(
      `ALTER TABLE scan_log
       ADD COLUMN PhishingAIScore TINYINT UNSIGNED NULL`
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

function prompt(question) {
  const interfaceInstance = readline.createInterface({
    input: process.stdin,
    output: process.stdout
  });
  return new Promise((resolve) => {
    interfaceInstance.question(question, (answer) => {
      interfaceInstance.close();
      resolve(answer.trim());
    });
  });
}

function promptForPassword(question) {
  if (!process.stdin.isTTY || typeof process.stdin.setRawMode !== 'function') {
    return Promise.reject(new Error('Run this command in an interactive terminal.'));
  }

  const input = process.stdin;
  process.stdout.write(question);
  return new Promise((resolve, reject) => {
    let password = '';

    function finish(error) {
      input.removeListener('data', onData);
      input.setRawMode(false);
      input.pause();
      process.stdout.write('\n');
      if (error) reject(error);
      else resolve(password);
    }

    function onData(data) {
      for (const character of data.toString('utf8')) {
        if (character === '\u0003') {
          finish(new Error('Password setup cancelled.'));
          return;
        }
        if (character === '\r' || character === '\n') {
          finish();
          return;
        }
        if (character === '\u0008' || character === '\u007f') {
          password = password.slice(0, -1);
        } else {
          password += character;
        }
      }
    }

    input.setRawMode(true);
    input.resume();
    input.on('data', onData);
  });
}

async function setAccountPasswordFromCli() {
  const email = await prompt('Account email: ');
  const password = await promptForPassword('New password (at least 8 characters): ');
  if (password.length < 8) {
    throw new Error('Password must be at least 8 characters long.');
  }

  const passwordHash = await hashPassword(password);
  const [result] = await pool.query(
    `UPDATE user_accounts
     SET PasswordHash = ?
     WHERE Email = ?`,
    [passwordHash, email]
  );
  if (result.affectedRows === 0) {
    throw new Error('No account was found with that email.');
  }

  console.log('Password set. The account can now log in.');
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

async function predictPhishingAi({ subject, body, links, attachments }) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 30000);
  let response;

  try {
    response = await fetch(`${MODEL_SERVICE_URL}/predict`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ subject, body, links, attachments }),
      signal: controller.signal
    });
  } catch (error) {
    if (error.name === 'AbortError') {
      throw new Error('Phishing AI did not respond within 30 seconds.');
    }
    throw new Error(
      `Phishing AI is unavailable. Check that the model service is running at ${MODEL_SERVICE_URL}.`
    );
  } finally {
    clearTimeout(timeout);
  }

  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error('Phishing AI returned an invalid response.');
  }

  if (!response.ok) {
    const detail = result && typeof result.detail === 'string' ? `: ${result.detail}` : '';
    throw new Error(`Phishing AI returned HTTP ${response.status}${detail}`);
  }

  if (
    !result ||
    !['safe', 'suspicious', 'phishing'].includes(result.verdict) ||
    !Number.isInteger(result.risk_score) ||
    result.risk_score < 0 ||
    result.risk_score > 100 ||
    !Array.isArray(result.reasons) ||
    !result.reasons.every((reason) => typeof reason === 'string')
  ) {
    throw new Error('Phishing AI returned an invalid result.');
  }

  return {
    verdict: result.verdict,
    risk_score: result.risk_score,
    reasons: result.reasons,
    model_version: typeof result.model_version === 'string' ? result.model_version : null
  };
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
  const {
    accountId,
    emailAddress,
    subject,
    emailContent,
    attachedLink,
    attachedFile,
    urlScanResults,
    riskScore,
    phishingAiAttachments
  } = req.body || {};

  if (!emailAddress) {
    return res.status(400).json({ error: 'Email address is required.' });
  }

  if (!Number.isInteger(accountId) || accountId < 1) {
    return res.status(400).json({ error: 'A logged-in account is required.' });
  }
  if (accountId !== req.accountId) {
    return res.status(403).json({ error: 'You can only save scans to your own account.' });
  }
  if (urlScanResults !== undefined &&
      (!Array.isArray(urlScanResults) || urlScanResults.length > 10)) {
    return res.status(400).json({ error: 'Invalid URLScan.io results.' });
  }
  if (phishingAiAttachments !== undefined &&
      (!Array.isArray(phishingAiAttachments) ||
       !phishingAiAttachments.every((name) => typeof name === 'string'))) {
    return res.status(400).json({ error: 'Invalid Phishing AI attachment names.' });
  }

  try {
    const modelSubject = typeof subject === 'string' ? subject : '';
    const modelBody = typeof emailContent === 'string' ? emailContent : '';
    let phishingAiResult = null;
    let phishingAiError = null;

    if (phishingAiAttachments && phishingAiAttachments.length > 20) {
      phishingAiError = 'Phishing AI accepts up to 20 attachment names.';
    } else if (!modelSubject.trim() && !modelBody.trim()) {
      phishingAiError = 'A subject or body is required for Phishing AI.';
    } else {
      const links = typeof attachedLink === 'string'
        ? attachedLink.split(/\r?\n/).map((link) => link.trim()).filter(Boolean)
        : [];
      try {
        phishingAiResult = await predictPhishingAi({
          subject: modelSubject,
          body: modelBody,
          links,
          attachments: phishingAiAttachments || []
        });
      } catch (error) {
        console.error('Phishing AI service error:', error);
        phishingAiError = error.message;
      }
    }

    const sql = `
      INSERT INTO scan_log (AccountId, EmailAddress, Subject, EmailContent, AttachedLink, AttachedFile, URLScanResults, RiskScore, PhishingAIVerdict, PhishingAIScore, ExecutedAt)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `;
    
    const [result] = await pool.query(sql, [
      accountId,
      emailAddress, 
      subject || null,    
      emailContent || null,
      attachedLink || null, 
      attachedFile || null,
      urlScanResults ? JSON.stringify(urlScanResults) : null,
      riskScore || 0.00,
      phishingAiResult ? phishingAiResult.verdict : null,
      phishingAiResult ? phishingAiResult.risk_score : null
    ]);

    res.status(201).json({
      message: 'Scan logged successfully!',
      scanId: result.insertId,
      phishingAiResult,
      phishingAiError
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
              AttachedLink, AttachedFile, URLScanResults, RiskScore,
              PhishingAIVerdict, PhishingAIScore, ExecutedAt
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

async function start() {
  try {
    await ensureSchema();
    if (process.argv[2] === '--set-account-password') {
      await setAccountPasswordFromCli();
      await pool.end();
      return;
    }

    app.listen(PORT, () => {
      console.log(`Server running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error('Application startup failed:', error);
    await pool.end();
    process.exitCode = 1;
  }
}

start();