'use strict';

const { createHash, createHmac, randomUUID } = require('node:crypto');

function canonical(timestamp, requestId, method, path, rawBody) {
  const bodyHash = createHash('sha256').update(rawBody).digest('hex');
  return [timestamp, requestId, method.toUpperCase(), path, bodyHash].join('\n');
}

function createSignedSarvamProxyFetcher({ proxyUrl, signingSecret, fetcher = fetch, now = () => Date.now(), uuid = randomUUID } = {}) {
  if (typeof proxyUrl !== 'string' || !proxyUrl.trim()) throw new TypeError('A proxy URL is required.');
  const parsedProxyUrl = new URL(proxyUrl);
  if (parsedProxyUrl.protocol !== 'https:' || parsedProxyUrl.username || parsedProxyUrl.password || parsedProxyUrl.search || parsedProxyUrl.hash) throw new TypeError('The proxy URL must be a clean HTTPS URL.');
  if (typeof signingSecret !== 'string' || Buffer.byteLength(signingSecret, 'utf8') < 32) throw new TypeError('A proxy signing secret of at least 32 bytes is required.');
  if (typeof fetcher !== 'function') throw new TypeError('A fetch implementation is required.');

  return async function signedProxyFetcher(targetUrl, init = {}) {
    const target = new URL(String(targetUrl));
    if (target.origin !== 'https://apps.sarvam.ai' || target.username || target.password || target.hash) throw new TypeError('Only approved Sarvam endpoints may be proxied.');
    const method = String(init.method || 'GET').toUpperCase();
    let operation;
    if (method === 'POST' && target.pathname.startsWith('/api/outbounds/v1/orgs/') && /\/workspaces\/[^/]+\/outbounds$/.test(target.pathname)) operation = 'outbound';
    else if (method === 'GET' && /^\/api\/analytics\/v1\/[^/]+\/[^/]+\/[^/]+\/attempts$/.test(target.pathname)) operation = 'analytics';
    else throw new TypeError('The requested Sarvam endpoint is not allowlisted.');

    let payload = null;
    if (operation === 'outbound') {
      try { payload = JSON.parse(String(init.body || '')); } catch { throw new TypeError('Outbound proxy body must be valid JSON.'); }
    }
    const body = JSON.stringify({ operation, targetPath: `${target.pathname}${target.search}`, payload });
    const timestamp = String(Math.floor(now() / 1000));
    const requestId = uuid();
    const signature = createHmac('sha256', signingSecret).update(canonical(timestamp, requestId, 'POST', '/v1/call', body)).digest('hex');
    const response = await fetcher(`${parsedProxyUrl.origin}/v1/call`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'x-ltech-timestamp': timestamp,
        'x-ltech-request-id': requestId,
        'x-ltech-signature': signature,
      },
      body,
      signal: init.signal,
    });
    const envelope = await response.json();
    const providerPayload = envelope?.data;
    return new Response(JSON.stringify(providerPayload ?? envelope), {
      status: response.status,
      headers: { 'content-type': 'application/json' },
    });
  };
}

module.exports = { createSignedSarvamProxyFetcher };
