'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { createHmac } = require('node:crypto');
const { createSignedSarvamProxyFetcher } = require('../lib/sarvam-proxy-client');

test('signs an outbound request and does not forward the Sarvam API key header', async () => {
  const secret = 'b'.repeat(64);
  let request;
  const proxy = createSignedSarvamProxyFetcher({
    proxyUrl: 'https://example.execute-api.ap-southeast-2.amazonaws.com',
    signingSecret: secret,
    now: () => 1796800000000,
    uuid: () => '123e4567-e89b-42d3-a456-426614174000',
    fetcher: async (url, init) => { request = { url, init }; return new Response(JSON.stringify({ data: { attempt_id: 'a1' } }), { status: 200 }); },
  });
  const response = await proxy('https://apps.sarvam.ai/api/outbounds/v1/orgs/o1/workspaces/w1/outbounds', {
    method: 'POST', headers: { 'X-API-Key': 'tenant-secret' }, body: JSON.stringify({ user_config: {} }),
  });
  assert.equal(response.status, 200);
  assert.equal(request.url, 'https://example.execute-api.ap-southeast-2.amazonaws.com/v1/call');
  assert.equal(request.init.headers['x-ltech-signature'].length, 64);
  assert.equal(JSON.stringify(request.init).includes('tenant-secret'), false);
  const expected = createHmac('sha256', secret).update([
    '1796800000', '123e4567-e89b-42d3-a456-426614174000', 'POST', '/v1/call',
    require('node:crypto').createHash('sha256').update(request.init.body).digest('hex'),
  ].join('\n')).digest('hex');
  assert.equal(request.init.headers['x-ltech-signature'], expected);
});

test('rejects arbitrary hosts and unapproved Sarvam paths', async () => {
  const proxy = createSignedSarvamProxyFetcher({ proxyUrl: 'https://example.com', signingSecret: 'c'.repeat(64) });
  await assert.rejects(proxy('https://evil.example/path'), /Only approved Sarvam endpoints/);
});
