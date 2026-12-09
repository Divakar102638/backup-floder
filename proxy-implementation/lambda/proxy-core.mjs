import { createHash, createHmac, timingSafeEqual, randomUUID } from 'node:crypto';

const MAX_CLOCK_SKEW_SECONDS = 300;
const REPLAY_TTL_SECONDS = 600;
const MAX_BODY_BYTES = 64 * 1024;
const SARVAM_ORIGIN = 'https://apps.sarvam.ai';

function json(statusCode, body) {
  return { statusCode, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' }, body: JSON.stringify(body) };
}
function sha256(value) { return createHash('sha256').update(value).digest('hex'); }
function canonical(timestamp, requestId, method, path, rawBody) {
  return [timestamp, requestId, method.toUpperCase(), path, sha256(rawBody)].join('\n');
}
function safeEqualHex(expected, supplied) {
  if (typeof supplied !== 'string' || !/^[a-f0-9]{64}$/i.test(supplied)) return false;
  const a = Buffer.from(expected, 'hex'); const b = Buffer.from(supplied, 'hex');
  return a.length === b.length && timingSafeEqual(a, b);
}
function header(event, name) {
  const headers = event?.headers || {};
  const key = Object.keys(headers).find((candidate) => candidate.toLowerCase() === name);
  return key ? headers[key] : undefined;
}
function parseEventBody(event) {
  if (typeof event.body !== 'string' || Buffer.byteLength(event.body, 'utf8') > MAX_BODY_BYTES) return null;
  try { return JSON.parse(event.body); } catch { return null; }
}
function validateTarget(operation, targetPath) {
  if (typeof targetPath !== 'string' || !targetPath.startsWith('/') || targetPath.startsWith('//') || targetPath.includes('\\') || /[\u0000-\u001f\u007f]/.test(targetPath)) return false;
  let parsed;
  try { parsed = new URL(targetPath, SARVAM_ORIGIN); } catch { return false; }
  if (parsed.origin !== SARVAM_ORIGIN || parsed.hash || parsed.username || parsed.password) return false;
  if (operation === 'outbound') return parsed.pathname.startsWith('/api/outbounds/v1/orgs/') && /\/workspaces\/[^/]+\/outbounds$/.test(parsed.pathname) && !parsed.search;
  if (operation === 'analytics') return /^\/api\/analytics\/v1\/[^/]+\/[^/]+\/[^/]+\/attempts$/.test(parsed.pathname) && parsed.searchParams.has('start_datetime') && parsed.searchParams.has('end_datetime');
  return false;
}

export function createProxyHandler({ getSigningSecret, getSarvamApiKey, putReplayRecord, fetcher = fetch, now = () => Date.now(), uuid = randomUUID }) {
  if (![getSigningSecret, getSarvamApiKey, putReplayRecord].every((fn) => typeof fn === 'function')) throw new TypeError('Proxy dependencies are required.');
  return async function handler(event) {
    const method = event?.requestContext?.http?.method;
    const routePath = event?.rawPath;
    if (method !== 'POST' || routePath !== '/v1/call') return json(404, { error: { code: 'NOT_FOUND', message: 'Route not found.' } });
    const rawBody = event.body || '';
    if (Buffer.byteLength(rawBody, 'utf8') > MAX_BODY_BYTES) return json(413, { error: { code: 'BODY_TOO_LARGE', message: 'Request body is too large.' } });
    const timestamp = header(event, 'x-ltech-timestamp');
    const requestId = header(event, 'x-ltech-request-id');
    const signature = header(event, 'x-ltech-signature');
    if (typeof timestamp !== 'string' || !/^\d{10}$/.test(timestamp) || typeof requestId !== 'string' || !/^[0-9a-f-]{36}$/i.test(requestId)) return json(401, { error: { code: 'INVALID_SIGNATURE', message: 'Request authentication failed.' } });
    const timestampNumber = Number(timestamp);
    if (Math.abs(Math.floor(now() / 1000) - timestampNumber) > MAX_CLOCK_SKEW_SECONDS) return json(401, { error: { code: 'STALE_REQUEST', message: 'Request authentication failed.' } });
    let signingSecret;
    try { signingSecret = await getSigningSecret(); } catch { return json(503, { error: { code: 'AUTH_UNAVAILABLE', message: 'Request authentication is unavailable.' } }); }
    if (typeof signingSecret !== 'string' || Buffer.byteLength(signingSecret, 'utf8') < 32) return json(503, { error: { code: 'AUTH_UNAVAILABLE', message: 'Request authentication is unavailable.' } });
    const expected = createHmac('sha256', signingSecret).update(canonical(timestamp, requestId, method, routePath, rawBody)).digest('hex');
    if (!safeEqualHex(expected, signature)) return json(401, { error: { code: 'INVALID_SIGNATURE', message: 'Request authentication failed.' } });
    const payload = parseEventBody(event);
    if (!payload || !['outbound', 'analytics'].includes(payload.operation) || !validateTarget(payload.operation, payload.targetPath)) return json(400, { error: { code: 'INVALID_PROXY_REQUEST', message: 'Proxy request is invalid.' } });
    if (payload.operation === 'outbound' && (!payload.payload || typeof payload.payload !== 'object' || Array.isArray(payload.payload))) return json(400, { error: { code: 'INVALID_PROXY_REQUEST', message: 'Proxy request is invalid.' } });
    if (payload.operation === 'analytics' && payload.payload !== null) return json(400, { error: { code: 'INVALID_PROXY_REQUEST', message: 'Proxy request is invalid.' } });
    try { await putReplayRecord({ requestId, ttl: timestampNumber + REPLAY_TTL_SECONDS }); }
    catch (error) {
      if (error?.name === 'ConditionalCheckFailedException') return json(409, { error: { code: 'REQUEST_REPLAYED', message: 'This request has already been processed.' } });
      return json(503, { error: { code: 'REPLAY_PROTECTION_UNAVAILABLE', message: 'Request validation is temporarily unavailable.' } });
    }
    let apiKey;
    try { apiKey = await getSarvamApiKey(); } catch { return json(503, { error: { code: 'PROVIDER_CREDENTIAL_UNAVAILABLE', message: 'Provider credentials are unavailable.' } }); }
    if (typeof apiKey !== 'string' || !apiKey || /[\u0000-\u0020\u007f]/.test(apiKey)) return json(503, { error: { code: 'PROVIDER_CREDENTIAL_UNAVAILABLE', message: 'Provider credentials are unavailable.' } });
    const upstreamMethod = payload.operation === 'outbound' ? 'POST' : 'GET';
    const upstreamHeaders = { 'X-API-Key': apiKey, Accept: 'application/json' };
    if (upstreamMethod === 'POST') upstreamHeaders['Content-Type'] = 'application/json';
    try {
      const response = await fetcher(`${SARVAM_ORIGIN}${payload.targetPath}`, { method: upstreamMethod, headers: upstreamHeaders, ...(upstreamMethod === 'POST' ? { body: JSON.stringify(payload.payload) } : {}), signal: AbortSignal.timeout(15000) });
      const text = await response.text();
      let data; try { data = text ? JSON.parse(text) : {}; } catch { data = { message: 'Provider returned an invalid response.' }; }
      return json(response.status, { data });
    } catch { return json(502, { error: { code: 'PROVIDER_UNAVAILABLE', message: 'The provider request could not be completed.' } }); }
  };
}
export const signing = Object.freeze({ canonical, sha256 });
