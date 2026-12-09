import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { createProxyHandler, signing } from './proxy-core.mjs';

const secret = 'a'.repeat(64);
const body = JSON.stringify({ operation: 'outbound', targetPath: '/api/outbounds/v1/orgs/o1/workspaces/w1/outbounds', payload: { user_config: { user_phone_number: '+919876500001' } } });
const timestamp = '1796800000';
const requestId = '123e4567-e89b-42d3-a456-426614174000';

function event(rawBody = body, sigSecret = secret) {
  const signature = createHmac('sha256', sigSecret)
    .update(signing.canonical(timestamp, requestId, 'POST', '/v1/call', rawBody))
    .digest('hex');
  return {
    rawPath: '/v1/call',
    requestContext: { http: { method: 'POST' } },
    headers: {
      'x-ltech-timestamp': timestamp,
      'x-ltech-request-id': requestId,
      'x-ltech-signature': signature,
    },
    body: rawBody,
  };
}

function setup({ putReplayRecord = async () => {}, fetcher = async () => new Response('{"attempt_id":"a1"}', { status: 200 }) } = {}) {
  let replayCalls = 0;
  const handler = createProxyHandler({
    getSigningSecret: async () => secret,
    getSarvamApiKey: async () => 'test-provider-key',
    putReplayRecord: async (item) => { replayCalls += 1; return putReplayRecord(item); },
    fetcher,
    now: () => 1796800000000,
  });
  return { handler, replayCalls: () => replayCalls };
}

test('accepts valid signed outbound and proxies to Sarvam', async () => {
  let upstream;
  const { handler } = setup({
    fetcher: async (url, init) => {
      upstream = { url, init };
      return new Response('{"attempt_id":"a1"}', { status: 200 });
    },
  });
  const result = await handler(event());
  assert.equal(result.statusCode, 200);
  assert.equal(upstream.url, 'https://apps.sarvam.ai/api/outbounds/v1/orgs/o1/workspaces/w1/outbounds');
  assert.equal(upstream.init.headers['X-API-Key'], 'test-provider-key');
});

test('rejects invalid signature before replay storage', async () => {
  const { handler, replayCalls } = setup();
  assert.equal((await handler(event(body, 'wrong-secret'))).statusCode, 401);
  assert.equal(replayCalls(), 0);
});

test('rejects stale timestamps', async () => {
  const { handler } = setup();
  const stale = event();
  stale.headers['x-ltech-timestamp'] = '1796799000';
  assert.equal((await handler(stale)).statusCode, 401);
});

test('rejects replayed request IDs', async () => {
  const { handler } = setup({
    putReplayRecord: async () => {
      const error = new Error('duplicate');
      error.name = 'ConditionalCheckFailedException';
      throw error;
    },
  });
  assert.equal((await handler(event())).statusCode, 409);
});

test('rejects arbitrary upstream targets', async () => {
  const invalid = JSON.stringify({
    operation: 'outbound',
    targetPath: 'https://evil.example/steal',
    payload: {},
  });
  const { handler } = setup();
  assert.equal((await handler(event(invalid))).statusCode, 400);
});

test('rejects unsupported routes', async () => {
  const { handler } = setup();
  const unsupported = event();
  unsupported.rawPath = '/v1/token/revoke';
  assert.equal((await handler(unsupported)).statusCode, 404);
});
