const assert = require('node:assert/strict');
const { test } = require('node:test');
const express = require('express');
const { getResult, submitUrl } = require('./urlScan');
const urlScanRouter = require('./router');

const scanId = '12345678-1234-1234-1234-123456789abc';

function restoreEnvironment(t) {
  const originalApiKey = process.env.URLScan_IO_API;
  const originalFetch = global.fetch;
  t.after(() => {
    if (originalApiKey === undefined) delete process.env.URLScan_IO_API;
    else process.env.URLScan_IO_API = originalApiKey;
    global.fetch = originalFetch;
  });
}

test('submits private URLScan scans using the configured API key', async (t) => {
  restoreEnvironment(t);
  process.env.URLScan_IO_API = 'test-api-key';
  global.fetch = async (url, options) => {
    assert.equal(url, 'https://urlscan.io/api/v1/scan');
    assert.equal(options.headers['api-key'], 'test-api-key');
    assert.deepEqual(JSON.parse(options.body), {
      url: 'https://example.test/',
      visibility: 'private'
    });
    return new Response(JSON.stringify({ uuid: scanId }), { status: 200 });
  };

  assert.deepEqual(await submitUrl('https://example.test/'), {
    uuid: scanId,
    resultUrl: `https://urlscan.io/result/${scanId}/`,
    status: 'submitted'
  });
});

test('returns a pending state while URLScan is still preparing a report', async (t) => {
  restoreEnvironment(t);
  process.env.URLScan_IO_API = 'test-api-key';
  global.fetch = async () => new Response(JSON.stringify({ message: 'Not ready' }), {
    status: 404
  });

  assert.deepEqual(await getResult(scanId), { uuid: scanId, status: 'pending' });
});

test('returns a concise result summary when URLScan completes', async (t) => {
  restoreEnvironment(t);
  process.env.URLScan_IO_API = 'test-api-key';
  global.fetch = async () => new Response(JSON.stringify({
    page: { url: 'https://example.test/login', domain: 'example.test', title: 'Sign in' },
    verdicts: {
      overall: { malicious: true, score: 100, categories: ['phishing'] }
    }
  }), { status: 200 });

  assert.deepEqual(await getResult(scanId), {
    uuid: scanId,
    resultUrl: `https://urlscan.io/result/${scanId}/`,
    status: 'completed',
    page: {
      url: 'https://example.test/login',
      domain: 'example.test',
      title: 'Sign in'
    },
    verdict: {
      malicious: true,
      score: 100,
      categories: ['phishing']
    }
  });
});

test('requires consent and accepts only HTTP(S) links', async (t) => {
  const app = express();
  app.use(express.json(), urlScanRouter);
  const server = app.listen(0, '127.0.0.1');
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  await new Promise((resolve) => server.once('listening', resolve));
  const endpoint = `http://127.0.0.1:${server.address().port}/scan`;

  const noConsent = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ urls: ['https://example.test/'], consent: false })
  });
  assert.equal(noConsent.status, 400);

  const unsupportedProtocol = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ urls: ['javascript:alert(1)'], consent: true })
  });
  assert.equal(unsupportedProtocol.status, 400);
});
