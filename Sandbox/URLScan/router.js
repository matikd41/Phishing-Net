const express = require('express');
const { getResult, submitUrl } = require('./urlScan');

const MAX_URLS_PER_REQUEST = 10;
const MAX_URL_LENGTH = 4096;
const router = express.Router();

function isHttpUrl(value) {
  if (typeof value !== 'string' || !value || value.length > MAX_URL_LENGTH) return false;
  try {
    const url = new URL(value);
    return (url.protocol === 'http:' || url.protocol === 'https:') &&
      !url.username && !url.password;
  } catch {
    return false;
  }
}

router.post('/scan', async (req, res) => {
  const { urls, consent } = req.body || {};
  if (consent !== true) {
    return res.status(400).json({ error: 'Explicit consent to submit links to URLScan.io is required.' });
  }
  if (!Array.isArray(urls) || urls.length < 1 || urls.length > MAX_URLS_PER_REQUEST) {
    return res.status(400).json({ error: `Submit between 1 and ${MAX_URLS_PER_REQUEST} URLs at a time.` });
  }
  if (!urls.every(isHttpUrl)) {
    return res.status(400).json({ error: 'Each link must be a valid HTTP or HTTPS URL without embedded credentials.' });
  }

  const scans = [];
  for (const url of urls) {
    try {
      scans.push({ url, ...await submitUrl(url) });
    } catch (error) {
      console.error('URLScan.io submission failed:', error.message);
      scans.push({ url, error: error.message });
    }
  }

  res.json({ scans });
});

router.get('/results/:uuid', async (req, res) => {
  const { uuid } = req.params;
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(uuid)) {
    return res.status(400).json({ error: 'Invalid URLScan.io scan ID.' });
  }

  try {
    const result = await getResult(uuid);
    return res.status(result.status === 'pending' ? 202 : 200).json(result);
  } catch (error) {
    console.error('URLScan.io result lookup failed:', error.message);
    return res.status(error.statusCode || 502).json({ error: error.message });
  }
});

module.exports = router;
