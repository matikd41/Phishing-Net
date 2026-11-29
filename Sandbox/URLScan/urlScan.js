const URLSCAN_API = 'https://urlscan.io';
const REQUEST_TIMEOUT_MS = 30000;
const SCAN_ID_PATTERN = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;

class UrlScanError extends Error {
  constructor(message, statusCode = 502) {
    super(message);
    this.name = 'UrlScanError';
    this.statusCode = statusCode;
  }
}

async function request(endpoint, options = {}) {
  const apiKey = process.env.URLScan_IO_API;
  if (!apiKey) {
    throw new UrlScanError('URLScan.io scanning is not configured on the server.', 503);
  }

  let response;
  try {
    response = await fetch(`${URLSCAN_API}${endpoint}`, {
      ...options,
      headers: {
        'api-key': apiKey,
        ...options.headers
      },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
    });
  } catch (error) {
    throw new UrlScanError(`Could not connect to URLScan.io: ${error.message}`);
  }

  let result;
  try {
    result = await response.json();
  } catch {
    if (!response.ok) {
      throw new UrlScanError(`URLScan.io request failed (HTTP ${response.status}).`, response.status);
    }
    throw new UrlScanError('URLScan.io returned an invalid response.');
  }

  if (!response.ok) {
    const detail = typeof result.message === 'string'
      ? `: ${result.message.slice(0, 300)}`
      : '';
    throw new UrlScanError(
      `URLScan.io request failed (HTTP ${response.status})${detail}`,
      response.status
    );
  }

  return result;
}

async function submitUrl(url) {
  const result = await request('/api/v1/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ url, visibility: 'private' })
  });

  if (typeof result.uuid !== 'string' || !SCAN_ID_PATTERN.test(result.uuid)) {
    throw new UrlScanError('URLScan.io did not return a valid scan ID.');
  }

  return {
    uuid: result.uuid,
    resultUrl: `${URLSCAN_API}/result/${result.uuid}/`,
    status: 'submitted'
  };
}

async function getResult(uuid) {
  try {
    const result = await request(`/api/v1/result/${encodeURIComponent(uuid)}/`);
    const page = result.page || {};
    const overallVerdict = result.verdicts && result.verdicts.overall
      ? result.verdicts.overall
      : {};

    return {
      uuid,
      resultUrl: `${URLSCAN_API}/result/${uuid}/`,
      status: 'completed',
      page: {
        url: page.url || null,
        domain: page.domain || null,
        title: page.title || null
      },
      verdict: {
        malicious: typeof overallVerdict.malicious === 'boolean'
          ? overallVerdict.malicious
          : null,
        score: Number.isFinite(overallVerdict.score) ? overallVerdict.score : null,
        categories: Array.isArray(overallVerdict.categories)
          ? overallVerdict.categories
          : []
      }
    };
  } catch (error) {
    if (error.statusCode === 404) return { uuid, status: 'pending' };
    throw error;
  }
}

module.exports = { UrlScanError, getResult, submitUrl };
