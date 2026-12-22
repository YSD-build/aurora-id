import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { startAurora } from './helpers.js';

describe('OpenAPI 文档（/openapi.json）', () => {
  let app;
  before(async () => { app = await startAurora(); });
  after(async () => { await app.close(); });

  test('返回合法的 OpenAPI 3.0 文档', async () => {
    const res = await fetch(app.base + '/openapi.json');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type') ?? '', /application\/json/);
    const doc = await res.json();
    assert.equal(doc.openapi, '3.0.3');
    assert.ok(doc.info.title.includes('Aurora ID'));
    assert.ok(doc.info.version);
    assert.ok(Array.isArray(doc.servers) && doc.servers[0].url);
    assert.ok(doc.paths && typeof doc.paths === 'object');
    assert.ok(doc.components.securitySchemes.bearerAuth);
  });

  test('覆盖核心 OIDC/OAuth 与验证码端点', async () => {
    const doc = await (await fetch(app.base + '/openapi.json')).json();
    const expected = ['/.well-known/openid-configuration', '/oauth2/auth', '/oauth2/token', '/oauth2/userinfo', '/oauth2/revoke', '/oauth2/introspect', '/oauth2/jwks', '/oauth2/register', '/captcha/challenge', '/captcha/verify', '/healthz', '/metrics'];
    for (const path of expected) {
      assert.ok(doc.paths[path], '缺少路径 ' + path);
      assert.ok(doc.paths[path].get || doc.paths[path].post, '缺少方法定义 ' + path);
    }
    assert.ok(doc.paths['/oauth2/token'].post.requestBody);
    assert.ok(doc.paths['/oauth2/auth'].get.parameters.length >= 6);
    assert.equal(doc.paths['/captcha/verify'].post.requestBody.content['application/json'].schema.required.includes('answer'), true);
  });

  test('发现文档与 OpenAPI 中的端点一致（发现文档的端点都出现在 OpenAPI 中）', async () => {
    const doc = await (await fetch(app.base + '/openapi.json')).json();
    const discovery = await (await fetch(app.base + '/.well-known/openid-configuration')).json();
    for (const [key, value] of Object.entries(discovery)) {
      if (!/^(authorization|token|userinfo|jwks|revocation|introspection|registration)_endpoint$/.test(key)) continue;
      const pathname = new URL(value).pathname;
      assert.ok(doc.paths[pathname], '发现文档端点 ' + key + '=' + pathname + ' 未出现在 OpenAPI 中');
    }
  });
});
