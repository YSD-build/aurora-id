import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

/* ---------- 测试用 CBOR 编码 + WebAuthn 构造 ---------- */
function head(major, length) {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 256) return Buffer.from([(major << 5) | 24, length]);
  const b = Buffer.alloc(3);
  b[0] = (major << 5) | 25;
  b.writeUInt16BE(length, 1);
  return b;
}
function cbor(value) {
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'boolean') return Buffer.from([value ? 0xf5 : 0xf4]);
  if (typeof value === 'string') { const b = Buffer.from(value, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (Array.isArray(value)) return Buffer.concat([head(4, value.length), ...value.map(cbor)]);
  if (value instanceof Map) {
    const parts = [];
    for (const [k, v] of value) parts.push(cbor(k), cbor(v));
    return Buffer.concat([head(5, value.size), ...parts]);
  }
  const keys = Object.keys(value);
  return Buffer.concat([head(5, keys.length), ...keys.flatMap((k) => [cbor(k), cbor(value[k])])]);
}
const b64u = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (text) => Buffer.from(String(text).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (String(text).length % 4)) % 4), 'base64');

function makeKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64')], [-3, Buffer.from(jwk.y, 'base64')]]);
  return { privateKey, cose };
}
function registrationResponse(key, { challenge, rpId, origin, credentialId = crypto.randomBytes(32) }) {
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  const authData = Buffer.concat([
    rpIdHash, Buffer.from([0x41]), Buffer.from([0, 0, 0, 1]), Buffer.alloc(16),
    Buffer.from([0, credentialId.length]), credentialId, cbor(key.cose),
  ]);
  const attestationObject = cbor({ fmt: 'none', attStmt: {}, authData });
  const clientDataJSON = b64u(Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin })));
  return {
    credentialId: b64u(credentialId),
    clientDataJSON,
    attestationObject: b64u(attestationObject),
  };
}
function assertionResponse(key, { challenge, rpId, origin, signCount = 2 }) {
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  const authData = Buffer.concat([rpIdHash, Buffer.from([0x01]), Buffer.from([0, 0, 0, signCount])]);
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
  const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();
  const signature = crypto.sign('sha256', Buffer.concat([authData, clientDataHash]), { key: key.privateKey, dsaEncoding: 'der' });
  return {
    clientDataJSON: b64u(clientDataJSON),
    authenticatorData: b64u(authData),
    signature: b64u(signature),
  };
}

const password = 'PasskeyPassw0rd!2026';

describe('Passkey（WebAuthn）注册与登录流程', () => {
  let app;

  before(async () => { app = await startAurora(); });
  after(async () => { await app.close(); });

  test('注册：challenge → attestation → 凭据入库；MFA 页显示通行密钥', async () => {
    const user = await makeUser(app.store, { email: 'passkey-user@example.test', password, name: '通行密钥用户' });
    const browser = new TestBrowser(app.base);
    const { html: loginHtml } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(loginHtml, '_csrf'), continue: '/account/mfa', email: user.email, password } });
    const { html: mfaHtml } = await browser.page('/account/mfa');
    assert.ok(mfaHtml.includes('通行密钥（Passkey）'), 'MFA 页应显示通行密钥区块');
    assert.ok(mfaHtml.includes('data-passkey-register'));
    const csrf = extractHidden(mfaHtml, '_csrf');

    const chRes = await browser.request('/account/passkeys/challenge', { headers: { Accept: 'application/json' } });
    assert.equal(chRes.status, 200);
    const ch = await chRes.json();
    assert.equal(ch.ok, true);
    assert.ok(ch.options.challenge && ch.options.rp.id === '127.0.0.1');
    assert.equal(ch.options.pubKeyCredParams[0].alg, -7);

    const key = makeKey();
    const response = registrationResponse(key, { challenge: ch.options.challenge, rpId: '127.0.0.1', origin: app.base });
    const reg = await browser.request('/account/passkeys', { method: 'POST', json: { _csrf: csrf, challengeId: ch.challengeId, name: '我的通行密钥', ...response } });
    assert.equal(reg.status, 200);
    const regData = await reg.json();
    assert.equal(regData.ok, true);
    const stored = app.store.findOne('webauthnCredentials', (c) => c.userId === user.id);
    assert.ok(stored, '凭据应入库');
    assert.equal(stored.name, '我的通行密钥');
    assert.equal(stored.publicKeyJwk.kty, 'EC');
    assert.ok(app.store.find('auditLogs', (i) => i.type === 'user.passkey_registered').length >= 1);
    // MFA 页显示已注册凭据
    const { html: after } = await browser.page('/account/mfa');
    assert.ok(after.includes('我的通行密钥'));
    assert.ok(after.includes('data-passkey-remove'));
  });

  test('登录：challenge → assertion → 会话建立；错误签名失败；未注册邮箱 404', async () => {
    const user = await makeUser(app.store, { email: 'passkey-login@example.test', password, name: '通行密钥登录' });
    // 先注册（已登录浏览器）
    const owner = new TestBrowser(app.base);
    const { html: loginHtml } = await owner.page('/login');
    await owner.request('/login', { method: 'POST', form: { _csrf: extractHidden(loginHtml, '_csrf'), continue: '/account/mfa', email: user.email, password } });
    const { html: mfaHtml } = await owner.page('/account/mfa');
    const csrf = extractHidden(mfaHtml, '_csrf');
    const ch = await (await owner.request('/account/passkeys/challenge', { headers: { Accept: 'application/json' } })).json();
    const key = makeKey();
    const regResp = registrationResponse(key, { challenge: ch.options.challenge, rpId: '127.0.0.1', origin: app.base });
    const reg = await (await owner.request('/account/passkeys', { method: 'POST', json: { _csrf: csrf, challengeId: ch.challengeId, name: '设备', ...regResp } })).json();
    assert.equal(reg.ok, true);
    const credentialId = regResp.credentialId;

    // 新浏览器：通行密钥登录
    const fresh = new TestBrowser(app.base);
    const { html: freshLogin } = await fresh.page('/login');
    const freshCsrf = extractHidden(freshLogin, '_csrf');
    const loginCh = await (await fresh.request('/login/passkey/challenge?email=' + encodeURIComponent(user.email), { headers: { Accept: 'application/json' } })).json();
    assert.equal(loginCh.ok, true);
    assert.equal(loginCh.options.allowCredentials[0].id, credentialId);
    const assertion = assertionResponse(key, { challenge: loginCh.options.challenge, rpId: '127.0.0.1', origin: app.base });
    const loginRes = await fresh.request('/login/passkey', { method: 'POST', json: { _csrf: freshCsrf, challengeId: loginCh.challengeId, credentialId, continue: '/account', ...assertion } });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    assert.equal(loginData.ok, true);
    assert.equal(loginData.redirect, '/account');
    // 会话已建立
    const account = await fresh.request('/account');
    assert.equal(account.status, 200, '应已登录');
    assert.ok(app.store.findOne('webauthnCredentials', (c) => c.credentialId === credentialId).signCount >= 2);

    // 错误签名 → 失败
    const fresh2 = new TestBrowser(app.base);
    const { html: l2 } = await fresh2.page('/login');
    const ch2 = await (await fresh2.request('/login/passkey/challenge?email=' + encodeURIComponent(user.email))).json();
    const badAssertion = assertionResponse(key, { challenge: ch2.options.challenge, rpId: '127.0.0.1', origin: app.base });
    badAssertion.signature = b64u(Buffer.concat([unb64u(badAssertion.signature).subarray(0, 10), Buffer.from([0, 0, 0])]));
    const bad = await (await fresh2.request('/login/passkey', { method: 'POST', json: { _csrf: extractHidden(l2, '_csrf'), challengeId: ch2.challengeId, credentialId, ...badAssertion } })).json();
    assert.equal(bad.ok, false);

    // 未注册邮箱 → 404
    const unknown = await (await fresh2.request('/login/passkey/challenge?email=nobody@example.test')).json();
    assert.equal(unknown.ok, false);
  });

  test('删除通行密钥后无法再用它登录', async () => {
    const user = await makeUser(app.store, { email: 'passkey-delete@example.test', password, name: '删除通行密钥' });
    const browser = new TestBrowser(app.base);
    const { html: lh } = await browser.page('/login');
    await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(lh, '_csrf'), continue: '/account/mfa', email: user.email, password } });
    const { html: mh } = await browser.page('/account/mfa');
    const csrf = extractHidden(mh, '_csrf');
    const ch = await (await browser.request('/account/passkeys/challenge')).json();
    const key = makeKey();
    const regResp = registrationResponse(key, { challenge: ch.options.challenge, rpId: '127.0.0.1', origin: app.base });
    await browser.request('/account/passkeys', { method: 'POST', json: { _csrf: csrf, challengeId: ch.challengeId, name: '待删', ...regResp } });
    const stored = app.store.findOne('webauthnCredentials', (c) => c.userId === user.id);
    const del = await (await browser.request('/account/passkeys/' + encodeURIComponent(stored.id) + '/delete', { method: 'POST', json: { _csrf: csrf } })).json();
    assert.equal(del.ok, true);
    assert.equal(app.store.get('webauthnCredentials', stored.id), null);
    const after = await (await browser.request('/login/passkey/challenge?email=' + encodeURIComponent(user.email))).json();
    assert.equal(after.ok, false, '删除后没有可用凭据');
  });
});
