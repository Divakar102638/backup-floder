import { SecretsManagerClient, GetSecretValueCommand } from '@aws-sdk/client-secrets-manager';
import { DynamoDBClient } from '@aws-sdk/client-dynamodb';
import { DynamoDBDocumentClient, PutCommand } from '@aws-sdk/lib-dynamodb';
import { createProxyHandler } from './proxy-core.mjs';

const region = process.env.AWS_REGION || 'ap-southeast-2';
const secrets = new SecretsManagerClient({ region });
const ddb = DynamoDBDocumentClient.from(new DynamoDBClient({ region }), { marshallOptions: { removeUndefinedValues: true } });

async function readSecret(arn, field) {
  if (!arn) throw new Error('Secret ARN is not configured.');
  const result = await secrets.send(new GetSecretValueCommand({ SecretId: arn, VersionStage: 'AWSCURRENT' }));
  const value = JSON.parse(result.SecretString || '{}')[field];
  if (typeof value !== 'string' || !value) throw new Error('Secret field is unavailable.');
  return value;
}

const handler = createProxyHandler({
  getSigningSecret: () => readSecret(process.env.PROXY_SIGNING_SECRET_ARN, 'signing_secret'),
  getSarvamApiKey: () => readSecret(process.env.SARVAM_API_KEY_SECRET_ARN, 'api_key'),
  putReplayRecord: ({ requestId, ttl }) => ddb.send(new PutCommand({
    TableName: process.env.DYNAMODB_REQUEST_IDS_TABLE,
    Item: { requestId, ttl },
    ConditionExpression: 'attribute_not_exists(requestId)',
  })),
});

export { handler };
