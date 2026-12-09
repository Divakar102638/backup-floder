# L.Tech Sarvam proxy security implementation (development draft)

This package is a local implementation draft based on the uploaded Catalyst source review ZIP and the AWS configuration facts supplied in the conversation. It has not been deployed.

## Components

- `lambda/proxy-core.mjs`: HMAC-SHA256 validation, timestamp window, target allowlist, replay check, and upstream proxy logic with injected dependencies.
- `lambda/index.mjs`: AWS Lambda adapter using Secrets Manager and DynamoDB SDK v3.
- `catalyst/lib/sarvam-proxy-client.js`: Catalyst-side signed fetch adapter.
- Tests cover signature acceptance/rejection, stale timestamps, replay rejection, target allowlisting, and signer behavior.

## Signing contract

Canonical string (UTF-8, newline separated):

`timestamp + "\\n" + requestId + "\\n" + HTTP method + "\\n" + rawPath + "\\n" + lowercase hex SHA-256(raw body)`

Signature: lowercase hex HMAC-SHA256 using the 32-byte-or-longer proxy signing secret.

Headers: `x-ltech-timestamp`, `x-ltech-request-id`, `x-ltech-signature`.

The timestamp is Unix seconds, request IDs are UUIDs, maximum clock skew is 300 seconds. Replay records use the existing `requestId` partition key and `ttl` TTL attribute; the Lambda uses a conditional PutItem so concurrent duplicates cannot both pass.

## Required Lambda environment

Already configured in the user's AWS account:

- `PROXY_SIGNING_SECRET_ARN` = ARN of `ltech/dev/proxy_signing_secret`
- `DYNAMODB_REQUEST_IDS_TABLE` = `ltech-request-ids-dev`
- `AWS_REGION` = `ap-southeast-2` (Lambda runtime setting)

Not yet configured and required before provider proxy operation:

- `SARVAM_API_KEY_SECRET_ARN` = ARN of a separately provisioned Secrets Manager secret whose JSON value is `{ "api_key": "..." }`.

Do not reuse the HMAC signing secret as the Sarvam API key. Do not put either secret in source control or chat.

## Important integration boundary

The uploaded Catalyst files currently use per-tenant Sarvam API keys through `createSarvamCredentialProvider` and call Sarvam directly in `sarvam-voice.js`. The previously selected L.Tech-managed shared Sarvam account design uses one shared provider key. This draft intentionally provides the signer and Lambda proxy separately but does not silently rewrite the existing tenant credential model or turn off `SARVAM_SECURITY_HOLD`. A reviewed integration change is still needed to replace the direct provider fetcher and reconcile tenant authorization with the selected shared-account design.

The existing API Gateway route is `POST /v1/call`. This draft uses that route for both outbound and Analytics operations, selected by the signed body `operation` field. It does not implement `/v1/token/revoke`; that route remains outside this proxy draft and must not be mistaken for an implemented revocation handler.

## Local test

From `lambda/`: `npm install` then `npm test`.
From `catalyst/`: run `node --test test/sarvam-proxy-client.test.js` with Node.js 22+.

No live Sarvam calls are made by these tests. `SARVAM_SECURITY_HOLD = true` in the original Catalyst source remains unchanged.

## Before any deployment

1. Confirm the shared Sarvam API key secret and its ARN. It does not exist in the inspected AWS configuration yet.
2. Review and approve the shared-key tenant isolation model and update the Catalyst voice service to use the signed proxy adapter while retaining existing tenant authorization.
3. Review the `POST /v1/token/revoke` route separately; do not leave a misleading active route contract.
4. Add the AWS SDK dependencies to the Lambda package, build a deployment ZIP, and test in a non-production environment.
5. Obtain explicit deployment approval. Keep `SARVAM_SECURITY_HOLD = true` until security review clears it.
