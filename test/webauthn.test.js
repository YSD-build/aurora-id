import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  decodeCbor,
  coseToJwk,
  derToP1363,
  parseAuthData,
  b64urlEncode,
  verifyRegistration,
  verifyAuthentication,
} from '../src/auth/webauthn.js';

/* ---------- 测试用最小 CBOR 编码器 ---------- */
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

const ISSUER = 'https://sso.example.test';
const RP_ID = 'sso.example.test';
const ORIGIN = 'https://sso.example.test';
const CHALLENGE = 'test-challenge-123';

function makeKey() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64');
  const y = Buffer.from(jwk.y, 'base64');
  const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, x], [-3, y]]);
  return { privateKey, cose };
}

function makeAttestation(key, { challenge = CHALLENGE, rpId = RP_ID, origin = ORIGIN, credentialId = crypto.randomBytes(32) } = {}) {
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([0x41]), // UP + AT
    Buffer.from([0, 0, 0, 1]), // signCount
    Buffer.alloc(16), // aaguid
    Buffer.from([0, credentialId.length]),
    credentialId,
    cbor(key.cose),
  ]);
  const attestationObject = cbor({ fmt: 'none', attStmt: {}, authData });
  const clientDataJSON = b64urlEncode(Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin })));
  return { credentialId: b64urlEncode(credentialId), clientDataJSON, attestationObject: b64urlEncode(attestationObject) };
}

function makeAssertion(key, credential, { challenge = CHALLENGE, rpId = RP_ID, origin = ORIGIN, signCount = 2, badSignature = false } = {}) {
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  const authData = Buffer.concat([rpIdHash, Buffer.from([0x01]), Buffer.from([0, 0, 0, signCount])]);
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
  const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();
  let signature = crypto.sign('sha256', Buffer.concat([authData, clientDataHash]), { key: key.privateKey, dsaEncoding: 'der' });
  if (badSignature) signature = Buffer.from(signature);
  if (badSignature) signature[signature.length - 1] ^= 0xff;
  return {
    clientDataJSON: b64urlEncode(clientDataJSON),
    authenticatorData: b64urlEncode(authData),
    signature: b64urlEncode(signature),
  };
}

describe('WebAuthn / Passkey 服务端验证（零依赖）', () => {
  test('CBOR 解码：整数、字符串、字节、数组、映射、布尔', () => {
    const bytes = cbor({ a: 1, b: 'x', c: Buffer.from([1, 2]), d: [true, false], e: -5 });
    const decoded = decodeCbor(bytes);
    assert.equal(decoded.get('a'), 1);
    assert.equal(decoded.get('b'), 'x');
    assert.deepEqual([...decoded.get('c')], [1, 2]);
    assert.deepEqual(decoded.get('d'), [true, false]);
    assert.equal(decoded.get('e'), -5);
  });

  test('注册验证：解析 attestationObject、校验 challenge/origin/rpId，提取 ES256 公钥', () => {
    const key = makeKey();
    const response = makeAttestation(key);
    const result = verifyRegistration(ISSUER, CHALLENGE, response);
    assert.equal(result.credentialId, response.credentialId);
    assert.equal(result.publicKeyJwk.kty, 'EC');
    assert.equal(result.publicKeyJwk.crv, 'P-256');
    assert.equal(result.signCount, 1);
    // 错误的 challenge / origin / type 应失败
    const wrongChallenge = makeAttestation(key, { challenge: 'other' });
    assert.throws(() => verifyRegistration(ISSUER, CHALLENGE, wrongChallenge), /challenge/);
    const wrongOrigin = makeAttestation(key, { origin: 'https://evil.example' });
    assert.throws(() => verifyRegistration(ISSUER, CHALLENGE, wrongOrigin), /origin/);
    const wrongRp = makeAttestation(key, { rpId: 'evil.example' });
    assert.throws(() => verifyRegistration(ISSUER, CHALLENGE, wrongRp), /rpIdHash/);
  });

  test('登录验证：用注册时的公钥验证 ES256 签名；篡改签名失败', async () => {
    const key = makeKey();
    const reg = verifyRegistration(ISSUER, CHALLENGE, makeAttestation(key));
    const credential = { credentialId: reg.credentialId, publicKeyJwk: reg.publicKeyJwk };
    const assertion = makeAssertion(key, credential);
    const result = await verifyAuthentication(ISSUER, CHALLENGE, credential, assertion);
    assert.equal(result.signCount, 2);
    // 篡改签名 → 失败
    const bad = makeAssertion(key, credential, { badSignature: true });
    await assert.rejects(() => verifyAuthentication(ISSUER, CHALLENGE, credential, bad), /签名/);
    // 错误 challenge → 失败
    const wrongChallenge = makeAssertion(key, credential, { challenge: 'other' });
    await assert.rejects(() => verifyAuthentication(ISSUER, CHALLENGE, credential, wrongChallenge), /challenge/);
    // 用另一把钥匙签名 → 失败
    const otherKey = makeKey();
    const otherAssertion = makeAssertion(otherKey, credential);
    await assert.rejects(() => verifyAuthentication(ISSUER, CHALLENGE, credential, otherAssertion), /签名/);
  });

  test('DER 转 P1363 与 COSE 公钥解析', () => {
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const sig = crypto.sign('sha256', Buffer.from('hello'), { key: privateKey, dsaEncoding: 'der' });
    const raw = derToP1363(sig);
    assert.equal(raw.length, 64);
    const ok = crypto.verify('sha256', Buffer.from('hello'), { key: publicKey, dsaEncoding: 'ieee-p1363' }, raw);
    assert.equal(ok, true);
    const jwk = publicKey.export({ format: 'jwk' });
    const cose = new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64')], [-3, Buffer.from(jwk.y, 'base64')]]);
    const parsed = coseToJwk(cose);
    assert.equal(parsed.crv, 'P-256');
    assert.equal(parsed.x, jwk.x);
  });

  test('authenticatorData 解析：rpIdHash、flags、signCount', () => {
    const authData = Buffer.concat([Buffer.alloc(32, 1), Buffer.from([0x05]), Buffer.from([0, 0, 0, 7])]);
    const parsed = parseAuthData(authData);
    assert.equal(parsed.signCount, 7);
    assert.equal(parsed.userPresent, true);
    assert.equal(parsed.userVerified, true);
    assert.equal(parsed.attested, false);
  });
});
