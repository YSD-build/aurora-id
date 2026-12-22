import crypto from 'node:crypto';

/**
 * 零依赖 WebAuthn（Passkey）服务端验证：
 *  - 注册：解析 attestationObject（CBOR）→ authData → COSE 公钥（ES256 / P-256），
 *    校验 clientDataJSON（type / challenge / origin）与 rpIdHash；attestation 采用 "none"（不验证证书链）。
 *  - 登录：用存储的公钥验证 authenticatorData || SHA-256(clientDataJSON) 的 ES256 签名（DER → P1363）。
 * 仅支持 ES256（-7）；依赖 Node 内置 WebCrypto（crypto.subtle）。
 */

export function b64urlEncode(buffer) {
  return Buffer.from(buffer).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function b64urlDecode(text) {
  const padded = String(text ?? '').replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(padded + '='.repeat((4 - (padded.length % 4)) % 4), 'base64');
}

/** 最小 CBOR 解码器（支持 uint / nint / bytes / text / array / map / tag / simple）。 */
export function decodeCbor(input) {
  const buffer = Buffer.isBuffer(input) ? input : Buffer.from(input);
  let offset = 0;
  const read = () => {
    if (offset >= buffer.length) throw new Error('cbor: unexpected end');
    const initial = buffer[offset++];
    const major = initial >> 5;
    const additional = initial & 0x1f;
    let length = additional;
    if (additional === 24) length = buffer[offset++];
    else if (additional === 25) { length = buffer.readUInt16BE(offset); offset += 2; }
    else if (additional === 26) { length = buffer.readUInt32BE(offset); offset += 4; }
    else if (additional === 27) { length = Number(buffer.readBigUInt64BE(offset)); offset += 8; }
    else if (additional >= 28) throw new Error('cbor: unsupported additional');
    switch (major) {
      case 0: return length;
      case 1: return -1 - length;
      case 2: {
        const value = buffer.subarray(offset, offset + length);
        offset += length;
        return Buffer.from(value);
      }
      case 3: {
        const value = buffer.subarray(offset, offset + length).toString('utf8');
        offset += length;
        return value;
      }
      case 4: {
        const items = [];
        for (let i = 0; i < length; i += 1) items.push(read());
        return items;
      }
      case 5: {
        const map = new Map();
        for (let i = 0; i < length; i += 1) {
          const key = read();
          map.set(key, read());
        }
        return map;
      }
      case 6: return read();
      case 7: {
        if (additional === 20) return false;
        if (additional === 21) return true;
        if (additional === 22) return null;
        if (additional === 23) return undefined;
        return null;
      }
      default: throw new Error('cbor: bad major ' + major);
    }
  };
  return read();
}

function mapGet(map, key) {
  if (map instanceof Map) {
    for (const [k, v] of map.entries()) {
      if (String(k) === String(key)) return v;
    }
  }
  return undefined;
}

/** 解析 COSE ES256 公钥为 JWK。 */
export function coseToJwk(coseKey) {
  const kty = mapGet(coseKey, 1);
  const crv = mapGet(coseKey, -1);
  const x = mapGet(coseKey, -2);
  const y = mapGet(coseKey, -3);
  if (kty !== 2 || crv !== 1) throw new Error('仅支持 ES256（EC2 / P-256）公钥');
  if (!x || !y) throw new Error('COSE 公钥缺少 x / y');
  return { kty: 'EC', crv: 'P-256', x: b64urlEncode(x), y: b64urlEncode(y), ext: false };
}

/** 把 DER 编码的 ECDSA 签名转成 WebCrypto 需要的 P1363（r || s）格式。 */
export function derToP1363(der) {
  const buffer = Buffer.from(der);
  if (buffer[0] !== 0x30) throw new Error('签名不是 DER 格式');
  let offset = 2;
  if (buffer[1] & 0x80) offset += buffer[1] & 0x7f;
  const readInt = () => {
    if (buffer[offset++] !== 0x02) throw new Error('DER 整数标记错误');
    const length = buffer[offset++];
    let value = buffer.subarray(offset, offset + length);
    offset += length;
    while (value.length > 32 && value[0] === 0) value = value.subarray(1);
    return value;
  };
  const r = readInt();
  const s = readInt();
  const out = Buffer.alloc(64);
  r.copy(out, 32 - r.length);
  s.copy(out, 64 - s.length);
  return out;
}

/** 解析 authenticatorData。 */
export function parseAuthData(authData) {
  const buffer = Buffer.from(authData);
  if (buffer.length < 37) throw new Error('authData 太短');
  const rpIdHash = buffer.subarray(0, 32);
  const flags = buffer[32];
  const signCount = buffer.readUInt32BE(33);
  const result = {
    rpIdHash,
    flags,
    signCount,
    userPresent: (flags & 0x01) !== 0,
    userVerified: (flags & 0x04) !== 0,
    attested: (flags & 0x40) !== 0,
  };
  if (result.attested) {
    if (buffer.length < 37 + 16 + 2) throw new Error('attested 数据不完整');
    const aaguid = buffer.subarray(37, 53);
    const idLength = buffer.readUInt16BE(53);
    const credentialId = buffer.subarray(55, 55 + idLength);
    const coseBytes = buffer.subarray(55 + idLength);
    result.aaguid = aaguid;
    result.credentialId = credentialId;
    result.coseKey = decodeCbor(coseBytes);
  }
  return result;
}

function parseClientData(response) {
  const raw = b64urlDecode(response.clientDataJSON);
  const data = JSON.parse(raw.toString('utf8'));
  return { raw, data };
}

function expectedRp(issuer) {
  const url = new URL(issuer);
  return { rpId: url.hostname, origin: url.origin };
}

export function newChallenge() {
  return b64urlEncode(crypto.randomBytes(32));
}

/** 注册选项（前端传给 navigator.credentials.create）。 */
export function registrationOptions(issuer, user, existingCredentials = []) {
  const { rpId } = expectedRp(issuer);
  return {
    challenge: newChallenge(),
    rp: { id: rpId, name: 'Aurora ID' },
    user: { id: b64urlEncode(Buffer.from(user.id, 'utf8')), name: user.email, displayName: user.name ?? user.email },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    timeout: 60000,
    attestation: 'none',
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'preferred' },
    excludeCredentials: existingCredentials.map((cred) => ({ type: 'public-key', id: cred.credentialId })),
  };
}

/** 登录选项。 */
export function authenticationOptions(issuer, credentials = []) {
  const { rpId } = expectedRp(issuer);
  return {
    challenge: newChallenge(),
    rpId,
    timeout: 60000,
    userVerification: 'preferred',
    allowCredentials: credentials.map((cred) => ({ type: 'public-key', id: cred.credentialId })),
  };
}

/**
 * 校验注册响应。返回 { credentialId, publicKeyJwk, signCount }。
 * 失败抛出带中文信息的 Error。
 */
export function verifyRegistration(issuer, expectedChallenge, response) {
  const { rpId, origin } = expectedRp(issuer);
  const { data: clientData } = parseClientData(response);
  if (clientData.type !== 'webauthn.create') throw new Error('clientData.type 应为 webauthn.create');
  if (clientData.challenge !== expectedChallenge) throw new Error('challenge 不匹配');
  if (clientData.origin !== origin) throw new Error('origin 不匹配');
  const attestation = decodeCbor(b64urlDecode(response.attestationObject));
  const authData = parseAuthData(mapGet(attestation, 'authData'));
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  if (!authData.rpIdHash.equals(rpIdHash)) throw new Error('rpIdHash 不匹配');
  if (!authData.userPresent) throw new Error('用户未完成验证');
  if (!authData.credentialId || !authData.coseKey) throw new Error('缺少凭据公钥');
  const publicKeyJwk = coseToJwk(authData.coseKey);
  return {
    credentialId: b64urlEncode(authData.credentialId),
    publicKeyJwk,
    signCount: authData.signCount,
  };
}

/** 校验登录（断言）响应。返回 { signCount }。 */
export async function verifyAuthentication(issuer, expectedChallenge, credential, response) {
  const { rpId, origin } = expectedRp(issuer);
  const { raw: clientDataRaw, data: clientData } = parseClientData(response);
  if (clientData.type !== 'webauthn.get') throw new Error('clientData.type 应为 webauthn.get');
  if (clientData.challenge !== expectedChallenge) throw new Error('challenge 不匹配');
  if (clientData.origin !== origin) throw new Error('origin 不匹配');
  const authDataRaw = b64urlDecode(response.authenticatorData);
  const authData = parseAuthData(authDataRaw);
  const rpIdHash = crypto.createHash('sha256').update(rpId).digest();
  if (!authData.rpIdHash.equals(rpIdHash)) throw new Error('rpIdHash 不匹配');
  if (!authData.userPresent) throw new Error('用户未完成验证');
  const key = await crypto.subtle.importKey('jwk', credential.publicKeyJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const clientDataHash = crypto.createHash('sha256').update(clientDataRaw).digest();
  const signed = Buffer.concat([authDataRaw, clientDataHash]);
  const signature = derToP1363(b64urlDecode(response.signature));
  const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, signed);
  if (!ok) throw new Error('签名验证失败');
  return { signCount: authData.signCount };
}
