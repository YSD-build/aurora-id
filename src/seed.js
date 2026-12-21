import fs from 'node:fs';
import path from 'node:path';
import { createUser, findUserByEmail, UserError } from './auth/users.js';
import { createClient, findClientByClientId, generateClientSecret, hashClientSecret } from './oauth/clients.js';
import { sha256Hex } from './crypto/tokens.js';
import { createVerifier, findVerifierByKeyId, verifyKeySecret } from './captcha/verifiers.js';

const DEMO_SCOPES = ['openid', 'email', 'profile', 'offline_access'];

/**
 * 幂等地准备一个内置演示 OAuth 客户端：
 *  - 登记本机开发回调地址与公网回调地址（PUBLIC_*_URL）
 *  - 若 seed.json 中的密钥与库中哈希一致则沿用，否则重置（保证配套应用能拿到可用密钥）
 */
function ensureSeedClient(store, existingSeed, spec) {
  const requiredRedirectUris = [...new Set([...spec.localRedirectUris, spec.redirectUri])];
  const requiredPostLogoutUris = [...new Set([...spec.localPostLogoutUris, spec.postLogoutRedirectUri])];
  let client = findClientByClientId(store, spec.clientId);
  let clientSecret = null;
  let created = false;
  let secretRotated = false;

  if (!client) {
    const result = createClient(store, {
      clientId: spec.clientId,
      name: spec.name,
      description: spec.description,
      homepageUrl: spec.homepageUrl,
      redirectUris: requiredRedirectUris,
      postLogoutRedirectUris: requiredPostLogoutUris,
      scopes: DEMO_SCOPES,
      ownerUserId: spec.ownerUserId,
      isPublic: false,
    });
    client = result.client;
    clientSecret = result.clientSecret;
    created = true;
    secretRotated = true;
  } else {
    const patch = {};
    if (client.ownerUserId !== spec.ownerUserId) patch.ownerUserId = spec.ownerUserId;
    if (client.name !== spec.name) patch.name = spec.name;
    if (!requiredRedirectUris.every((uri) => (client.redirectUris ?? []).includes(uri))) {
      patch.redirectUris = [...new Set([...(client.redirectUris ?? []), ...requiredRedirectUris])];
    }
    if (!requiredPostLogoutUris.every((uri) => (client.postLogoutRedirectUris ?? []).includes(uri))) {
      patch.postLogoutRedirectUris = [...new Set([...(client.postLogoutRedirectUris ?? []), ...requiredPostLogoutUris])];
    }
    if (!DEMO_SCOPES.every((scope) => (client.scopes ?? []).includes(scope))) {
      patch.scopes = [...new Set([...(client.scopes ?? []), ...DEMO_SCOPES])];
    }
    if (Object.keys(patch).length > 0) store.update('clients', client.id, patch);

    const existingSecret = existingSeed?.[spec.seedKey]?.clientSecret;
    if (existingSecret && client.clientSecretHash && sha256Hex(existingSecret) === client.clientSecretHash) {
      clientSecret = existingSecret;
    } else {
      clientSecret = generateClientSecret();
      store.update('clients', client.id, { clientSecretHash: hashClientSecret(clientSecret), secretIssuedAt: new Date().toISOString() });
      secretRotated = true;
    }
  }

  return {
    client,
    clientSecret,
    created,
    secretRotated,
    entry: {
      clientId: client.clientId,
      clientName: client.name,
      clientSecret,
      redirectUri: spec.redirectUri,
      postLogoutRedirectUri: spec.postLogoutRedirectUri,
      redirectUris: requiredRedirectUris,
      postLogoutRedirectUris: requiredPostLogoutUris,
    },
  };
}

/**
 * 幂等地准备演示数据：
 *  - 演示用户（alice@aurora.dev）
 *  - 演示 OAuth 客户端（demo-web-app），用于示例 RP（rp-demo）
 *  - 测试应用 OAuth 客户端（test-app），用于测试应用（test-app）
 *  - data/seed.json（含客户端密钥，供两个配套应用读取；chmod 600）
 */
export async function ensureSeed({ config, store }, options = {}) {
  const demo = config.demo;
  const testApp = config.testApp;
  const result = {
    userCreated: false,
    user: null,
    client: null,
    testAppClient: null,
    seedInfo: null,
    clientCreated: false,
    secretRotated: false,
    testAppClientCreated: false,
    testAppSecretRotated: false,
  };

  let user = findUserByEmail(store, demo.email);
  if (!user) {
    try {
      user = await createUser(store, { email: demo.email, password: demo.password, name: demo.name, emailVerified: true });
      result.userCreated = true;
    } catch (error) {
      if (!(error instanceof UserError)) throw error;
      user = findUserByEmail(store, demo.email);
    }
  }
  result.user = user;

  // 管理员角色：把 config.adminEmails 中的账户提升为 admin（含演示账户）
  const adminEmails = new Set((config.adminEmails ?? []).map((item) => String(item).toLowerCase()));
  for (const account of store.collection('users')) {
    const shouldBeAdmin = adminEmails.has(String(account.email).toLowerCase());
    const currentRole = account.role ?? 'user';
    if (shouldBeAdmin && currentRole !== 'admin') store.update('users', account.id, { role: 'admin' });
  }

  const seedFile = path.join(config.dataDir, 'seed.json');
  let existingSeed = null;
  if (fs.existsSync(seedFile)) {
    try {
      existingSeed = JSON.parse(fs.readFileSync(seedFile, 'utf8'));
    } catch {
      existingSeed = null;
    }
  }

  const demoResult = ensureSeedClient(store, existingSeed, {
    seedKey: 'demoClient',
    clientId: demo.clientId,
    name: demo.clientName,
    description: '示例依赖方应用：演示授权码 + PKCE 接入 Aurora ID 的完整流程',
    homepageUrl: demo.homepageUrl,
    localRedirectUris: ['http://localhost:4100/callback'],
    localPostLogoutUris: ['http://localhost:4100/'],
    redirectUri: demo.redirectUri,
    postLogoutRedirectUri: demo.postLogoutRedirectUri,
    ownerUserId: user.id,
  });
  result.client = demoResult.client;
  result.clientCreated = demoResult.created;
  result.secretRotated = demoResult.secretRotated;
  result.redirectUris = demoResult.entry.redirectUris;
  result.postLogoutRedirectUris = demoResult.entry.postLogoutRedirectUris;

  const testResult = ensureSeedClient(store, existingSeed, {
    seedKey: 'testAppClient',
    clientId: testApp.clientId,
    name: testApp.clientName,
    description: testApp.description,
    homepageUrl: testApp.homepageUrl,
    localRedirectUris: ['http://localhost:4200/callback'],
    localPostLogoutUris: ['http://localhost:4200/'],
    redirectUri: testApp.redirectUri,
    postLogoutRedirectUri: testApp.postLogoutRedirectUri,
    ownerUserId: user.id,
  });
  result.testAppClient = testResult.client;
  result.testAppClientCreated = testResult.created;
  result.testAppSecretRotated = testResult.secretRotated;

  // 为测试应用创建滑块验证码验证器（幂等：沿用已有密钥；凭据写入 seed.json 供 test-app 服务端读取）
  let captchaVerifier = null;
  let captchaKeySecret = null;
  const existingCaptcha = existingSeed?.testAppCaptcha;
  if (existingCaptcha?.keyId) {
    const found = findVerifierByKeyId(store, existingCaptcha.keyId);
    if (found && verifyKeySecret(found, existingCaptcha.keySecret) && found.clientId === testResult.client.clientId) {
      captchaVerifier = found;
      captchaKeySecret = existingCaptcha.keySecret;
    }
  }
  if (!captchaVerifier) {
    try {
      const created = createVerifier(store, {
        ownerUserId: user.id,
        clientId: testResult.client.clientId,
        name: '测试应用滑块验证码',
        imageUrl: '',
        settings: { tolerance: 10, ttlSeconds: 300, difficulty: 2, whitelistIPs: [], blacklistIPs: [] },
      });
      captchaVerifier = created.verifier;
      captchaKeySecret = created.keySecret;
    } catch (error) {
      result.captchaWarning = error.message;
    }
  }
  result.testAppCaptcha = captchaVerifier;
  result.testAppCaptchaSecret = captchaKeySecret;

  if (options.writeSeedFile !== false) {
    const seedInfo = {
      issuer: config.issuer,
      generatedAt: new Date().toISOString(),
      demoUser: { email: demo.email, password: demo.password, name: demo.name },
      demoClient: demoResult.entry,
      testAppClient: testResult.entry,
      testAppCaptcha: captchaVerifier ? { keyId: captchaVerifier.keyId, keySecret: captchaKeySecret } : null,
    };
    fs.writeFileSync(seedFile, JSON.stringify(seedInfo, null, 2), { mode: 0o600 });
    result.seedInfo = seedInfo;
  }
  return result;
}
