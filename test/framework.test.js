import { describe, test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { createApp, HttpError } from '../src/framework/index.js';
import { compileTemplate, TemplateError, escapeHtml, createRenderer } from '../src/framework/templates.js';
import { parseCookies, serializeCookie } from '../src/framework/cookies.js';
import { TestBrowser, makeTempDir, rmDir, assertSecurityHeaders } from './helpers.js';

/* ================================================================== *
 * 主应用：路由 / 请求体 / 响应 / 静态资源 / 错误页
 * ================================================================== */

describe('自研框架 · HTTP 层', () => {
  let tempRoot;
  let viewsDir;
  let publicDir;
  let app;
  let server;
  let base;
  let port;

  before(async () => {
    tempRoot = makeTempDir('aurora-framework-');
    viewsDir = path.join(tempRoot, 'views');
    publicDir = path.join(tempRoot, 'public');
    fs.mkdirSync(path.join(viewsDir, 'partials'), { recursive: true });
    fs.mkdirSync(path.join(publicDir, 'nested'), { recursive: true });

    fs.writeFileSync(
      path.join(viewsDir, 'layout.html'),
      '<!doctype html><html><head><title>{{title}}</title></head><body><div id="layout-frame">LAYOUT[{{title}}]{{{body}}}</div></body></html>',
    );
    fs.writeFileSync(
      path.join(viewsDir, 'error.html'),
      '<section id="error-page"><h1>{{status}} {{message}}</h1><p id="error-code">CODE:{{code}}</p></section>',
    );
    fs.writeFileSync(
      path.join(viewsDir, 'page.html'),
      '<main id="page">PAGE:{{title}}|{{#if user}}{{user.name}}{{/if}}|{{> badge}}</main>',
    );
    fs.writeFileSync(path.join(viewsDir, 'partials', 'badge.html'), '<span class="badge">{{label}}</span>');
    // 供模板引擎测试使用的视图
    fs.writeFileSync(path.join(viewsDir, 'index.html'), '{{title}}|{{> badge}}');
    fs.writeFileSync(path.join(viewsDir, 'list.html'), '{{#each items}}{{> row}}{{/each}}');
    fs.writeFileSync(path.join(viewsDir, 'partials', 'row.html'), '[{{@index}}:{{name}}]');
    fs.writeFileSync(path.join(viewsDir, 'missing-partial.html'), 'x{{> nope}}');
    fs.writeFileSync(path.join(viewsDir, 'bad-syntax.html'), '{{#if a}}x');
    fs.writeFileSync(path.join(viewsDir, 'nested.html'), '<b>{{title}}</b>');

    fs.writeFileSync(path.join(publicDir, 'app.js'), 'console.log("framework static js");');
    fs.writeFileSync(path.join(publicDir, 'style.css'), 'body { color: rgb(1, 2, 3); }');
    fs.writeFileSync(path.join(publicDir, 'data.json'), JSON.stringify({ ok: true }));
    fs.writeFileSync(path.join(publicDir, 'nested', 'deep.txt'), 'deep static file');
    fs.writeFileSync(path.join(publicDir, 'unknown.xyz'), 'binary-ish');
    fs.writeFileSync(path.join(tempRoot, 'secret.txt'), 'TOP-SECRET-CONTENT');

    app = createApp({
      viewsDir,
      layout: 'layout',
      errorView: 'error',
      bodyLimit: 1024,
      name: 'framework-test',
    });
    app.static('/assets', publicDir);

    app.get('/', (ctx) => ctx.text('home'));
    app.get('/hello/', (ctx) => ctx.text('hello-normalized'));
    app.get('/users/:id', (ctx) => ctx.json({ id: ctx.params.id, path: ctx.path }));
    app.get('/items/:name', (ctx) => ctx.json({ name: ctx.params.name }));
    app.get('/files/*', (ctx) => ctx.text('wild:' + ctx.params.wildcard));
    app.post('/only-post', (ctx) => ctx.json({ ok: true }));
    app.get('/json', (ctx) => ctx.json({ ok: true, n: 1 }, 201));
    app.get('/redirect', (ctx) => ctx.redirect('/target?x=1'));
    app.get('/render', (ctx) => ctx.render('page', { title: '渲染页', label: '标签', user: { name: '小艾' } }));
    app.get('/x-request-id', (ctx) => ctx.json({ requestId: ctx.requestId }));
    app.get('/target', (ctx) => ctx.text('target'));

    app.get('/cookies/set', (ctx) => {
      ctx.cookies.set('a', '1', { httpOnly: true });
      ctx.cookies.set('b', '2');
      ctx.text('set');
    });
    app.get('/cookies/read', (ctx) => ctx.json({ a: ctx.cookies.get('a') ?? null, b: ctx.cookies.get('b') ?? null }));
    app.get('/cookies/clear', (ctx) => {
      ctx.cookies.clear('a');
      ctx.text('cleared');
    });
    app.get('/cookie-same', (ctx) => {
      ctx.cookies.set('fresh', 'v1', { path: '/x' });
      ctx.json({ fresh: ctx.cookies.get('fresh') });
    });

    app.post('/echo/json', async (ctx) => ctx.json({ body: await ctx.body() }));
    app.post('/echo/form', async (ctx) => ctx.json({ body: await ctx.body() }));
    app.post('/echo/text', async (ctx) => ctx.json({ body: await ctx.body() }));

    app.get('/throw', () => {
      throw new HttpError(418, '茶壶', { code: 'teapot' });
    });
    app.get('/boom', () => {
      throw new Error('内部细节: 不应泄露');
    });
    app.get('/missing-view', (ctx) => ctx.render('does-not-exist', {}));

    server = await app.listen(0, '127.0.0.1');
    port = server.address().port;
    base = 'http://127.0.0.1:' + port;
  });

  after(async () => {
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(resolve));
    rmDir(tempRoot);
  });

  function req(pathname, init = {}) {
    return fetch(base + pathname, { redirect: 'manual', ...init });
  }

  function rawRequest(pathname, options = {}) {
    return new Promise((resolve, reject) => {
      const request = http.request(
        {
          host: '127.0.0.1',
          port,
          path: pathname,
          method: options.method ?? 'GET',
          headers: options.headers ?? {},
        },
        (res) => {
          const chunks = [];
          res.on('data', (chunk) => chunks.push(chunk));
          res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
        },
      );
      request.on('error', reject);
      if (options.body !== undefined) request.write(options.body);
      request.end();
    });
  }

  /* ---------------- 路由 ---------------- */

  test('静态路径、:param 解码与 * 通配', async () => {
    const home = await req('/');
    assert.equal(home.status, 200);
    assert.equal(await home.text(), 'home');

    const user = await req('/users/u-123');
    assert.equal(user.status, 200);
    assert.deepEqual(await user.json(), { id: 'u-123', path: '/users/u-123' });

    const decoded = await req('/items/hello%20world');
    assert.deepEqual(await decoded.json(), { name: 'hello world' });

    const encoded = await req('/items/a%2Fb%20%E4%B8%AD%E6%96%87');
    assert.deepEqual(await encoded.json(), { name: 'a/b 中文' });

    const wild = await req('/files/a/b/c.txt');
    assert.equal(await wild.text(), 'wild:a/b/c.txt');

    const wildEncoded = await req('/files/a%2Fb');
    assert.equal(await wildEncoded.text(), 'wild:a/b');

    const wildTop = await req('/files/one.txt');
    assert.equal(await wildTop.text(), 'wild:one.txt');
  });

  test('路径末尾斜杠与重复斜杠归一化', async () => {
    const trailing = await req('/users/u-1/');
    assert.equal(trailing.status, 200);
    assert.equal((await trailing.json()).id, 'u-1');

    const routeTrailing = await req('/hello/');
    assert.equal(routeTrailing.status, 200);
    assert.equal(await routeTrailing.text(), 'hello-normalized');

    const noTrailing = await req('/hello');
    assert.equal(noTrailing.status, 200);

    const doubled = await req('/users//u-2');
    assert.equal(doubled.status, 200);
    assert.equal((await doubled.json()).id, 'u-2');

    const messy = await req('/users///u-3//');
    assert.equal(messy.status, 200);
    assert.equal((await messy.json()).id, 'u-3');

    // 原始 request-target 以 "//" 开头时，不得被误解析为协议相对 URL（host 混淆）
    const rawDoubled = await rawRequest('//users///u-3//');
    assert.equal(rawDoubled.status, 200);
    assert.equal(JSON.parse(rawDoubled.body).id, 'u-3');
    const rawQuery = await rawRequest('//users/u-2?x=1');
    assert.equal(rawQuery.status, 200);
    assert.equal(JSON.parse(rawQuery.body).id, 'u-2');
  });

  test('未知路由 404：HTML 错误页与 JSON 按 Accept 区分', async () => {
    const html = await req('/no-such-page');
    assert.equal(html.status, 404);
    assert.match(html.headers.get('content-type'), /text\/html/);
    const body = await html.text();
    assert.ok(body.includes('LAYOUT[404]'), '自定义错误页应被布局包裹');
    assert.ok(body.includes('id="error-page"'));
    assert.ok(body.includes('404 页面不存在'));
    assert.ok(body.includes('CODE:not_found'));

    const json = await req('/no-such-page', { headers: { Accept: 'application/json' } });
    assert.equal(json.status, 404);
    assert.match(json.headers.get('content-type'), /application\/json/);
    assert.deepEqual(await json.json(), { error: 'not_found', error_description: '页面不存在' });

    // /api 前缀无论 Accept 为何都返回 JSON
    const api = await req('/api/nope', { headers: { Accept: 'text/html' } });
    assert.equal(api.status, 404);
    assert.equal((await api.json()).error, 'not_found');
  });

  test('已知路径但方法不支持 → 405 且带 Allow 头', async () => {
    const res = await req('/users/u-1', { method: 'POST' });
    assert.equal(res.status, 405);
    assert.equal(res.headers.get('allow'), 'GET, HEAD');
    const body = await res.text();
    assert.ok(body.includes('405'));
    assert.ok(body.includes('method_not_allowed'));

    const onlyPost = await req('/only-post');
    assert.equal(onlyPost.status, 405);
    assert.equal(onlyPost.headers.get('allow'), 'POST');

    const notFoundOptions = await req('/whatever', { method: 'OPTIONS' });
    assert.equal(notFoundOptions.status, 404);
  });

  test('HEAD 自动匹配 GET 且不返回 body', async () => {
    const head = await req('/users/u-9', { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(head.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.ok(Number(head.headers.get('content-length')) > 0);
    assert.equal(await head.text(), '');

    const headText = await req('/hello', { method: 'HEAD' });
    assert.equal(headText.status, 200);
    assert.equal(await headText.text(), '');
  });

  test('OPTIONS → 204 + Allow', async () => {
    const res = await req('/users/u-1', { method: 'OPTIONS' });
    assert.equal(res.status, 204);
    assert.equal(res.headers.get('allow'), 'GET, HEAD');
    assert.equal(await res.text(), '');

    const postOnly = await req('/only-post', { method: 'OPTIONS' });
    assert.equal(postOnly.status, 204);
    assert.equal(postOnly.headers.get('allow'), 'POST');
  });

  /* ---------------- 请求体 ---------------- */

  test('JSON 请求体解析；非法 JSON → 400', async () => {
    const ok = await req('/echo/json', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ a: 1, nested: { b: [1, 2] }, title: '中文' }),
    });
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { body: { a: 1, nested: { b: [1, 2] }, title: '中文' } });

    const bad = await req('/echo/json', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{bad json',
    });
    assert.equal(bad.status, 400);
    const badText = await bad.text();
    assert.ok(badText.includes('400'));
    assert.ok(badText.includes('invalid_json'), '错误页应展示错误码 invalid_json');

    // JSON 标量按 { _value } 包装
    const scalar = await req('/echo/json', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '42' });
    assert.deepEqual(await scalar.json(), { body: { _value: 42 } });

    // 空请求体 → {}
    const empty = await req('/echo/json', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '' });
    assert.deepEqual(await empty.json(), { body: {} });
  });

  test('表单请求体解析：重复键成数组、URL 编码中文与特殊字符', async () => {
    const body = 'a=1&a=2&name=%E4%B8%AD%E6%96%87&plus=hello+world&special=%26%3D%25';
    const res = await req('/echo/form', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
    });
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {
      body: { a: ['1', '2'], name: '中文', plus: 'hello world', special: '&=%' },
    });

    const single = await req('/echo/form', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: 'x=1',
    });
    assert.deepEqual((await single.json()).body, { x: '1' });

    const triple = await req('/echo/form', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'tag=a&tag=b&tag=c',
    });
    assert.deepEqual((await triple.json()).body, { tag: ['a', 'b', 'c'] });

    const plain = await req('/echo/text', { method: 'POST', headers: { 'Content-Type': 'text/plain' }, body: 'raw text' });
    assert.deepEqual(await plain.json(), { body: { _raw: 'raw text' } });
  });

  test('请求体超过大小限制 → 413', async () => {
    const big = 'x'.repeat(2000);
    const res = await req('/echo/form', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: 'data=' + big,
    });
    assert.equal(res.status, 413);
    const body = await res.text();
    assert.ok(body.includes('413'));
    assert.ok(body.includes('payload_too_large'));
  });

  /* ---------------- 响应辅助 ---------------- */

  test('ctx.json 的 Content-Type 与状态码、ctx.redirect 的 Location', async () => {
    const json = await req('/json', { headers: { Accept: 'text/html' } });
    assert.equal(json.status, 201);
    assert.equal(json.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.equal(json.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await json.json(), { ok: true, n: 1 });

    const redirect = await req('/redirect');
    assert.equal(redirect.status, 302);
    assert.equal(redirect.headers.get('location'), '/target?x=1');
    assert.match(redirect.headers.get('content-type'), /text\/html/);
    assert.equal(redirect.headers.get('cache-control'), 'no-store');
    const redirectBody = await redirect.text();
    assert.ok(redirectBody.includes('href="/target?x=1"'));
  });

  test('ctx.render 自动用布局包裹视图并渲染 partial', async () => {
    const res = await req('/render');
    assert.equal(res.status, 200);
    assert.match(res.headers.get('content-type'), /text\/html/);
    const html = await res.text();
    assert.ok(html.startsWith('<!doctype html>'));
    assert.ok(html.includes('LAYOUT[渲染页]'), '布局应拿到 title');
    assert.ok(html.includes('PAGE:渲染页|小艾|'), '视图内容应嵌入布局');
    assert.ok(html.includes('<span class="badge">标签</span>'), 'partial 应被渲染');
  });

  test('Cookie 设置、读取、清除与多 Cookie 同时写入', async () => {
    const browser = new TestBrowser(base);
    const set = await browser.request('/cookies/set');
    assert.equal(set.status, 200);
    const setCookies = set.headers.getSetCookie();
    assert.equal(setCookies.length, 2, '一个响应应同时写入两个 Cookie');
    assert.ok(setCookies.some((item) => item.startsWith('a=1;')));
    assert.ok(setCookies.some((item) => item.startsWith('b=2;')));
    assert.ok(setCookies.every((item) => item.includes('Path=/') && item.includes('HttpOnly') && item.includes('SameSite=Lax')));
    assert.equal(browser.getCookie('a'), '1');
    assert.equal(browser.getCookie('b'), '2');

    const read = await browser.request('/cookies/read');
    assert.deepEqual(await read.json(), { a: '1', b: '2' });

    // 同一响应内写入后立即读取
    const same = await browser.request('/cookie-same');
    assert.deepEqual(await same.json(), { fresh: 'v1' });
    assert.ok(same.headers.getSetCookie().some((item) => item.startsWith('fresh=v1;') && item.includes('Path=/x')));

    const cleared = await browser.request('/cookies/clear');
    assert.equal(cleared.status, 200);
    const clearCookie = cleared.headers.getSetCookie().find((item) => item.startsWith('a='));
    assert.ok(clearCookie, '应下发清除 Cookie 的 Set-Cookie');
    assert.ok(clearCookie.includes('Max-Age=0'));
    assert.equal(browser.getCookie('a'), null);
    assert.equal(browser.getCookie('b'), '2', '不应影响其它 Cookie');

    const readAfter = await browser.request('/cookies/read');
    assert.deepEqual(await readAfter.json(), { a: null, b: '2' });
  });

  test('Cookie 解析与序列化单元行为', () => {
    assert.deepEqual(parseCookies('a=1; b=hello%20world; c="quoted"; d=raw%ZZ; noequals'), {
      a: '1',
      b: 'hello world',
      c: 'quoted',
      d: 'raw%ZZ',
    });
    assert.deepEqual(parseCookies('dup=first; dup=second'), { dup: 'first' });
    assert.deepEqual(parseCookies(''), {});
    assert.deepEqual(parseCookies(undefined), {});

    const serialized = serializeCookie('name', '值 with space', { maxAge: 60, httpOnly: true, secure: true, sameSite: 'Strict' });
    assert.equal(serialized, 'name=%E5%80%BC%20with%20space; Max-Age=60; Path=/; HttpOnly; Secure; SameSite=Strict');
    assert.equal(serializeCookie('x', 'v', { maxAge: -5 }), 'x=v; Max-Age=0; Path=/; HttpOnly; SameSite=Lax');
    assert.equal(serializeCookie('x', 'v', { httpOnly: false, sameSite: false }), 'x=v; Path=/');
    assert.throws(() => serializeCookie('bad name', 'v'), TypeError);
    assert.throws(() => serializeCookie('bad;name', 'v'), TypeError);
  });

  /* ---------------- 静态资源 ---------------- */

  test('静态资源：MIME 类型与内容', async () => {
    const css = await req('/assets/style.css');
    assert.equal(css.status, 200);
    assert.equal(css.headers.get('content-type'), 'text/css; charset=utf-8');
    assert.equal(await css.text(), 'body { color: rgb(1, 2, 3); }');
    assert.ok(css.headers.get('etag'));
    assert.ok(css.headers.get('last-modified'));
    assert.equal(css.headers.get('cache-control'), 'public, max-age=0, must-revalidate');

    const js = await req('/assets/app.js');
    assert.equal(js.headers.get('content-type'), 'text/javascript; charset=utf-8');
    assert.equal(await js.text(), 'console.log("framework static js");');

    const json = await req('/assets/data.json');
    assert.equal(json.headers.get('content-type'), 'application/json; charset=utf-8');
    assert.deepEqual(await json.json(), { ok: true });

    const deep = await req('/assets/nested/deep.txt');
    assert.equal(deep.headers.get('content-type'), 'text/plain; charset=utf-8');
    assert.equal(await deep.text(), 'deep static file');

    const unknown = await req('/assets/unknown.xyz');
    assert.equal(unknown.status, 200);
    assert.equal(unknown.headers.get('content-type'), 'application/octet-stream');

    const head = await req('/assets/style.css', { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal(await head.text(), '');
  });

  test('静态资源：ETag 条件请求 → 304', async () => {
    const first = await req('/assets/style.css');
    const etag = first.headers.get('etag');
    assert.ok(etag);
    this_etag: {
      const cached = await req('/assets/style.css', { headers: { 'If-None-Match': etag } });
      assert.equal(cached.status, 304);
      assert.equal(await cached.text(), '');
      assert.equal(cached.headers.get('etag'), etag);

      const mismatch = await req('/assets/style.css', { headers: { 'If-None-Match': '"something-else"' } });
      assert.equal(mismatch.status, 200);
      assert.equal(await mismatch.text(), 'body { color: rgb(1, 2, 3); }');

      const list = await req('/assets/style.css', { headers: { 'If-None-Match': '"other", ' + etag } });
      assert.equal(list.status, 304);
    }
  });

  test('静态资源：路径穿越被拒，不泄露挂载目录之外的文件', async () => {
    const encodedSlash = await rawRequest('/assets/%2e%2e%2fsecret.txt');
    assert.equal(encodedSlash.status, 403);
    assert.ok(!encodedSlash.body.includes('TOP-SECRET-CONTENT'));

    const doubleEncoded = await rawRequest('/assets/..%2f..%2fsecret.txt');
    assert.equal(doubleEncoded.status, 403);
    assert.ok(!doubleEncoded.body.includes('TOP-SECRET-CONTENT'));

    const nulByte = await rawRequest('/assets/style.css%00.js');
    assert.equal(nulByte.status, 403);

    // 字面 ../ 会被 URL 规范化移出挂载点，落到路由层 404，同样拿不到文件
    const literal = await rawRequest('/assets/../secret.txt');
    assert.equal(literal.status, 404);
    assert.ok(!literal.body.includes('TOP-SECRET-CONTENT'));
  });

  test('静态资源：不存在的文件回落到路由（404）', async () => {
    const html = await req('/assets/nope.js');
    assert.equal(html.status, 404);
    assert.match(html.headers.get('content-type'), /text\/html/);
    const body = await html.text();
    assert.ok(body.includes('404'));
    assert.ok(body.includes('error-page'));

    // 挂载点本身不当作文件处理
    const mount = await req('/assets');
    assert.equal(mount.status, 404);

    // POST 到静态路径不处理，回落到路由 404
    const post = await req('/assets/style.css', { method: 'POST' });
    assert.equal(post.status, 404);
  });

  /* ---------------- 错误页与安全头 ---------------- */

  test('自定义错误页：HttpError 的状态、消息、错误码与布局', async () => {
    const res = await req('/throw');
    assert.equal(res.status, 418);
    assert.match(res.headers.get('content-type'), /text\/html/);
    const html = await res.text();
    assert.ok(html.includes('LAYOUT[418]'));
    assert.ok(html.includes('id="error-page"'));
    assert.ok(html.includes('418 茶壶'));
    assert.ok(html.includes('CODE:teapot'));

    // /throw 带 JSON Accept 时走框架统一 JSON 错误
    const json = await req('/throw', { headers: { Accept: 'application/json' } });
    assert.equal(json.status, 418);
    assert.deepEqual(await json.json(), { error: 'teapot', error_description: '茶壶' });
  });

  test('未捕获异常统一为 500，不泄露内部信息', async () => {
    const html = await req('/boom');
    assert.equal(html.status, 500);
    assert.match(html.headers.get('content-type'), /text\/html/);
    const body = await html.text();
    assert.ok(body.includes('500 服务器内部错误'));
    assert.ok(body.includes('CODE:server_error'));
    assert.ok(!body.includes('内部细节'), '不应把内部错误信息暴露给用户');

    const json = await req('/boom', { headers: { Accept: 'application/json' } });
    assert.equal(json.status, 500);
    assert.deepEqual(await json.json(), { error: 'server_error', error_description: '服务器内部错误' });

    // 视图不存在（TemplateError）同样由统一错误处理兜底
    const missing = await req('/missing-view');
    assert.equal(missing.status, 500);
    const missingBody = await missing.text();
    assert.ok(missingBody.includes('500 服务器内部错误'));
    assert.ok(!missingBody.includes('模板不存在'));
  });

  test('响应带基础安全响应头与 X-Request-Id', async () => {
    for (const pathname of ['/hello', '/no-such-page', '/json', '/throw']) {
      const res = await req(pathname);
      assertSecurityHeaders(res);
      assert.equal(res.headers.get('x-content-type-options'), 'nosniff', pathname);
      assert.ok(res.headers.get('x-request-id'), pathname + ' 应带 X-Request-Id');
    }
    const custom = await req('/x-request-id', { headers: { 'X-Request-Id': 'client-req-1' } });
    assert.equal((await custom.json()).requestId, 'client-req-1');
  });
});

/* ================================================================== *
 * 中间件
 * ================================================================== */

async function withServer(app, fn) {
  const srv = await app.listen(0, '127.0.0.1');
  const base = 'http://127.0.0.1:' + srv.address().port;
  try {
    return await fn(base);
  } finally {
    srv.closeAllConnections?.();
    await new Promise((resolve) => srv.close(resolve));
  }
}

describe('自研框架 · 中间件与错误处理', () => {
  test('中间件按注册顺序 onion 模型执行', async () => {
    const mini = createApp({ name: 'mini-order' });
    const order = [];
    mini.use(async (ctx, next) => {
      order.push('m1:before');
      await next();
      order.push('m1:after');
    });
    mini.use(async (ctx, next) => {
      order.push('m2:before');
      await next();
      order.push('m2:after');
    });
    mini.use(async (ctx, next) => {
      ctx.state.shared = 'from-m3';
      await next();
    });
    mini.get('/chain', (ctx) => {
      order.push('handler:' + ctx.state.shared);
      ctx.text('ok');
    });

    await withServer(mini, async (base) => {
      const res = await fetch(base + '/chain');
      assert.equal(res.status, 200);
      assert.equal(await res.text(), 'ok');
      assert.deepEqual(order, ['m1:before', 'm2:before', 'handler:from-m3', 'm2:after', 'm1:after']);
    });
  });

  test('中间件可短路请求，不再执行后续中间件与路由', async () => {
    const mini = createApp({ name: 'mini-short' });
    const seen = [];
    mini.use(async (ctx, next) => {
      seen.push('m1:' + ctx.path);
      if (ctx.path === '/short') {
        ctx.set('X-Short-Circuit', 'yes');
        return ctx.text('short-circuited');
      }
      await next();
    });
    mini.use(async (ctx, next) => {
      seen.push('m2:' + ctx.path);
      await next();
    });
    mini.get('/short', (ctx) => ctx.text('route-short'));
    mini.get('/long', (ctx) => ctx.text('route-long'));

    await withServer(mini, async (base) => {
      const short = await fetch(base + '/short');
      assert.equal(short.status, 200);
      assert.equal(await short.text(), 'short-circuited');
      assert.equal(short.headers.get('x-short-circuit'), 'yes');
      assert.deepEqual(seen, ['m1:/short']);

      const long = await fetch(base + '/long');
      assert.equal(await long.text(), 'route-long');
      assert.deepEqual(seen, ['m1:/short', 'm1:/long', 'm2:/long']);
    });
  });

  test('中间件抛出普通异常 → 统一处理为 500 且不泄露信息', async () => {
    const mini = createApp({ name: 'mini-throw' });
    mini.use(async () => {
      throw new Error('中间件内部错误: 秘密信息');
    });
    mini.get('/x', (ctx) => ctx.text('never'));

    await withServer(mini, async (base) => {
      const res = await fetch(base + '/x');
      assert.equal(res.status, 500);
      const text = await res.text();
      assert.equal(text, '500 服务器内部错误');
      assert.ok(!text.includes('秘密信息'));
    });
  });

  test('中间件可捕获下游错误并改写为受控响应', async () => {
    const mini = createApp({ name: 'mini-catch' });
    mini.use(async (ctx, next) => {
      try {
        await next();
      } catch (error) {
        ctx.set('X-Caught-By', 'middleware');
        ctx.json({ error: 'handled', detail: error.message }, 502);
      }
    });
    mini.get('/fail', () => {
      throw new Error('下游故障');
    });

    await withServer(mini, async (base) => {
      const res = await fetch(base + '/fail');
      assert.equal(res.status, 502);
      assert.equal(res.headers.get('x-caught-by'), 'middleware');
      assert.deepEqual(await res.json(), { error: 'handled', detail: '下游故障' });
    });
  });

  test('同一中间件调用 next() 两次 → 500', async () => {
    const mini = createApp({ name: 'mini-double-next' });
    mini.use(async (ctx, next) => {
      await next();
      await next();
    });
    mini.use(async (ctx, next) => {
      await next();
    });
    mini.get('/double', async () => {
      /* 处理器不主动响应，错误处理由框架兜底 */
    });

    await withServer(mini, async (base) => {
      const res = await fetch(base + '/double');
      assert.equal(res.status, 500);
      assert.ok((await res.text()).includes('500'));
    });
  });

  test('HttpError 自定义响应头与错误码透传', async () => {
    const mini = createApp({ name: 'mini-httperror' });
    mini.get('/limited', () => {
      throw new HttpError(429, '请求过于频繁', { code: 'rate_limited', headers: { 'Retry-After': '30' } });
    });
    mini.get('/teapot', () => {
      throw new HttpError(418, '茶壶', { code: 'teapot' });
    });
    mini.get('/hidden', () => {
      throw new HttpError(503, '数据库连接串: secret', { expose: false });
    });

    await withServer(mini, async (base) => {
      const limited = await fetch(base + '/limited', { headers: { Accept: 'application/json' } });
      assert.equal(limited.status, 429);
      assert.equal(limited.headers.get('retry-after'), '30');
      assert.equal(limited.headers.get('cache-control'), 'no-store');
      assert.deepEqual(await limited.json(), { error: 'rate_limited', error_description: '请求过于频繁' });

      // 非 JSON 路径（无 renderer）→ 纯文本错误
      const teapot = await fetch(base + '/teapot');
      assert.equal(teapot.status, 418);
      assert.match(teapot.headers.get('content-type'), /text\/plain/);
      assert.equal(await teapot.text(), '418 茶壶');

      const hidden = await fetch(base + '/hidden', { headers: { Accept: 'application/json' } });
      assert.equal(hidden.status, 503);
      const hiddenBody = await hidden.json();
      assert.equal(hiddenBody.error, 'server_error');
      assert.equal(hiddenBody.error_description, '服务器内部错误');
      assert.ok(!JSON.stringify(hiddenBody).includes('secret'));
    });
  });
});

/* ================================================================== *
 * 模板引擎
 * ================================================================== */

describe('自研框架 · 模板引擎', () => {
  const render = (source, data, options) => compileTemplate(source, options).render(data);

  test('{{ }} 转义输出，{{{ }}} 原始输出', () => {
    const name = "<b>\"x\" & 'y'</b>";
    const out = render('{{name}}|{{{name}}}', { name });
    assert.equal(out, '&lt;b&gt;&quot;x&quot; &amp; &#39;y&#39;&lt;/b&gt;|<b>"x" & \'y\'</b>');
    assert.equal(render('{{n}}', { n: 0 }), '0');
    assert.equal(render('{{n}}', { n: false }), 'false');
  });

  test('XSS：{{ }} 必须转义 script 等危险内容', () => {
    const out = render('<p>{{bio}}</p>', { bio: '<script>alert("xss")</script>' });
    assert.equal(out, '<p>&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;</p>');
    assert.ok(!out.includes('<script'));

    const img = render('<div>{{avatar}}</div>', { avatar: '<img src=x onerror=alert(1)>' });
    assert.ok(!img.includes('<img'));
    assert.ok(img.includes('&lt;img src=x onerror=alert(1)&gt;'));

    // 原始输出仅用于受信任内容（如布局注入 body）
    assert.equal(render('{{{html}}}', { html: '<em>ok</em>' }), '<em>ok</em>');
    assert.equal(escapeHtml(undefined), '');
    assert.equal(escapeHtml('a&b<c>"d"\'e\''), 'a&amp;b&lt;c&gt;&quot;d&quot;&#39;e&#39;');
  });

  test('if / else if / else', () => {
    const tpl = '{{#if level}}L{{else if high}}H{{else}}N{{/if}}';
    assert.equal(render(tpl, { level: 'line' }), 'L');
    assert.equal(render(tpl, { level: 0, high: true }), 'H');
    assert.equal(render(tpl, { level: '', high: false }), 'N');
    assert.equal(render(tpl, {}), 'N');
    assert.equal(render('{{#if a}}{{#if b}}AB{{else}}A!B{{/if}}{{else}}!A{{/if}}', { a: true, b: true }), 'AB');
    assert.equal(render('{{#if a}}{{#if b}}AB{{else}}A!B{{/if}}{{else}}!A{{/if}}', { a: true, b: false }), 'A!B');
    assert.equal(render('{{#if a}}{{#if b}}AB{{else}}A!B{{/if}}{{else}}!A{{/if}}', { a: false, b: true }), '!A');
  });

  test('unless', () => {
    assert.equal(render('{{#unless hidden}}显示{{/unless}}', { hidden: false }), '显示');
    assert.equal(render('{{#unless hidden}}显示{{/unless}}', {}), '显示');
    assert.equal(render('{{#unless hidden}}显示{{else}}隐藏{{/unless}}', { hidden: true }), '隐藏');
  });

  test('each：数组遍历与 @index/@key/@first/@last/this', () => {
    const tpl = '{{#each items}}{{@index}}/{{@key}}:{{this}}{{#if @first}}[首]{{/if}}{{#if @last}}[尾]{{/if}};{{/each}}';
    assert.equal(render(tpl, { items: ['a', 'b', 'c'] }), '0/0:a[首];1/1:b;2/2:c[尾];');
    assert.equal(render(tpl, { items: ['only'] }), '0/0:only[首][尾];');

    assert.equal(
      render('{{#each users}}{{name}}#{{@index}}{{#if @first}}!{{/if}};{{/each}}', { users: [{ name: '甲' }, { name: '乙' }] }),
      '甲#0!;乙#1;',
    );
    assert.equal(
      render('{{#each users}}{{this.name}}/{{name}};{{/each}}', { users: [{ name: '甲' }, { name: '乙' }] }),
      '甲/甲;乙/乙;',
    );
  });

  test('each：对象遍历使用 @key，原始值通过 this 输出', () => {
    const tpl = '{{#each scores}}{{@key}}={{this}}{{#if @first}}[首]{{/if}}{{#if @last}}[尾]{{/if}};{{/each}}';
    assert.equal(render(tpl, { scores: { alice: 1, bob: 2 } }), 'alice=1[首];bob=2[尾];');
    assert.equal(render(tpl, { scores: { only: 'x' } }), 'only=x[首][尾];');
  });

  test('each：else 分支、嵌套遍历与 ../ 访问外层', () => {
    assert.equal(render('{{#each items}}X{{else}}EMPTY{{/each}}', { items: [] }), 'EMPTY');
    assert.equal(render('{{#each items}}X{{else}}EMPTY{{/each}}', {}), 'EMPTY');
    assert.equal(render('{{#each items}}X{{else}}EMPTY{{/each}}', { items: {} }), 'EMPTY');
    assert.equal(render('{{#each items}}X{{else}}EMPTY{{/each}}', { items: ['a'] }), 'X');

    const data = {
      title: 'T',
      groups: [
        { name: 'g1', tags: ['a', 'b'] },
        { name: 'g2', tags: [] },
      ],
    };
    const tpl = '{{#each groups}}{{@index}}:{{name}}({{#each tags}}{{this}}{{#if @last}}{{else}},{{/if}}{{/each}})[{{../title}}];{{/each}}';
    assert.equal(render(tpl, data), '0:g1(a,b)[T];1:g2()[T];');
    assert.equal(render('{{#each groups}}{{@index}}:{{../groups.length}};{{/each}}', data), '0:2;1:2;');
  });

  test('with 块与 else', () => {
    assert.equal(render('{{#with user}}{{name}}/{{../title}}/{{age}}{{/with}}', { title: 'T', user: { name: 'N', age: 30 } }), 'N/T/30');
    assert.equal(render('{{#with missing}}X{{else}}NONE{{/with}}', {}), 'NONE');
    assert.equal(render('{{#with user}}X{{else}}NONE{{/with}}', { user: null }), 'NONE');
    assert.equal(render('{{#with user}}X{{else}}NONE{{/with}}', { user: '' }), 'X');
    assert.equal(render('{{#with count}}{{this}}{{else}}ZERO{{/with}}', { count: 0 }), '0');
  });

  test('partial：编译期注入与在 each 内调用', () => {
    const withPartial = compileTemplate('{{#each items}}{{> row}}{{/each}}', {
      partials: (name) => (name === 'row' ? compileTemplate('[{{@index}}:{{name}}]') : null),
    });
    assert.equal(withPartial.render({ items: [{ name: 'a' }, { name: 'b' }] }), '[0:a][1:b]');

    const outer = compileTemplate('{{title}}|{{> badge}}', {
      partials: (name) => (name === 'badge' ? compileTemplate('<b>{{label}}</b>') : null),
    });
    assert.equal(outer.render({ title: 'T', label: 'L' }), 'T|<b>L</b>');

    assert.throws(
      () => compileTemplate('{{> nope}}').render({}),
      (error) => error instanceof TemplateError && /找不到 partial/.test(error.message),
    );
  });

  test('注释、字面量、缺失变量输出空、嵌套路径与 length', () => {
    assert.equal(render('a{{! 这是注释 }}b{{!}}c', {}), 'abc');
    assert.equal(
      render("{{true}}|{{false}}|{{42}}|{{-3.5}}|{{'hi'}}|{{\"quo\"}}|{{null}}|{{undefined}}", {}),
      'true|false|42|-3.5|hi|quo||',
    );
    assert.equal(render('[{{missing}}][{{missing.deep}}][{{user.name}}]', {}), '[][][]');
    assert.equal(render('[{{user.name}}]', { user: null }), '[]');
    assert.equal(
      render('{{user.profile.name}}/{{items.length}}/{{text.length}}', { user: { profile: { name: '小艾' } }, items: [1, 2, 3], text: 'abcd' }),
      '小艾/3/4',
    );
    // 字面量在 if 条件中同样生效
    assert.equal(render('{{#if true}}YES{{/if}}{{#if false}}NO{{/if}}', {}), 'YES');
  });

  test('非法模板抛 TemplateError（未闭合、标签不匹配等）', () => {
    const cases = [
      ['{{name', /未闭合的 \{\{ 标签/],
      ['{{{raw', /未闭合的 \{\{\{ 标签/],
      ['{{#if a}}x', /块未闭合/],
      ['{{#each items}}x', /块未闭合/],
      ['{{#each items}}x{{/if}}', /闭合标签不匹配/],
      ['x{{/if}}', /多余的闭合标签/],
      ['{{#for x}}y{{/for}}', /无法识别的块标签/],
      ['{{#if}}x{{/if}}', /缺少表达式/],
      ['{{else}}', /不在块内/],
      ['{{#if a}}x{{else}}y{{else}}z{{/if}}', /多个 \{\{else\}\}/],
      ['{{#each items}}{{else if x}}{{/each}}', /只有 if 块支持 else if/],
      ['{{#if a}}x{{else foo}}y{{/if}}', /无法识别的 else 标签/],
      ['{{>}}', /partial 名称不能为空/],
      ['{{/unknown}}', /无法识别的闭合标签/],
    ];
    for (const [source, pattern] of cases) {
      assert.throws(
        () => compileTemplate(source, { file: 'bad.html' }),
        (error) => {
          assert.ok(error instanceof TemplateError, source + ' 应抛 TemplateError');
          assert.equal(error.name, 'TemplateError');
          assert.equal(error.file, 'bad.html');
          assert.match(error.message, pattern, source + ' 的错误信息应匹配 ' + pattern);
          return true;
        },
        source,
      );
    }
  });

  test('createRenderer：布局包裹、partial 目录、错误视图与非法视图名', () => {
    const dir = makeTempDir('aurora-views-');
    try {
      fs.mkdirSync(path.join(dir, 'partials'), { recursive: true });
      fs.writeFileSync(path.join(dir, 'layout.html'), '<html><head><title>{{title}}</title></head><body>{{{body}}}</body></html>');
      fs.writeFileSync(path.join(dir, 'index.html'), '{{title}}|{{> badge}}');
      fs.writeFileSync(path.join(dir, 'partials', 'badge.html'), '<span class="badge">{{label}}</span>');
      fs.writeFileSync(path.join(dir, 'list.html'), '{{#each items}}{{> row}}{{/each}}');
      fs.writeFileSync(path.join(dir, 'partials', 'row.html'), '[{{@index}}:{{name}}]');
      fs.writeFileSync(path.join(dir, 'missing-partial.html'), 'x{{> nope}}');
      fs.writeFileSync(path.join(dir, 'broken.html'), '{{#if a}}x');
      fs.writeFileSync(path.join(dir, 'page.html'), '<p>{{title}}</p>');
      const renderer = createRenderer({ viewsDir: dir, layout: 'layout' });

      assert.equal(
        renderer.render('index', { title: '标题', label: '标签' }),
        '<html><head><title>标题</title></head><body>标题|<span class="badge">标签</span></body></html>',
      );
      assert.equal(renderer.render('list', { items: [{ name: 'a' }, { name: 'b' }] }, { layout: null }), '[0:a][1:b]');
      assert.equal(renderer.render('page', { title: '无布局' }, { layout: null }), '<p>无布局</p>');
      assert.equal(renderer.render('page.html', { title: '带扩展名' }, { layout: false }), '<p>带扩展名</p>');

      assert.throws(
        () => renderer.render('missing-partial', {}),
        (error) => error instanceof TemplateError && /找不到 partial|模板不存在/.test(error.message),
      );
      assert.throws(() => renderer.render('broken', {}), (error) => error instanceof TemplateError && /块未闭合/.test(error.message));
      assert.throws(() => renderer.render('does-not-exist', {}), (error) => error instanceof TemplateError && /模板不存在/.test(error.message));
      assert.throws(() => renderer.render('../escape', {}), (error) => error instanceof TemplateError && /非法的视图名称/.test(error.message));

      // 提供 errorView 数据时的典型调用（status/message/code）
      assert.throws(
        () => renderer.render('broken', { title: '500' }),
        (error) => error instanceof TemplateError,
      );
    } finally {
      rmDir(dir);
    }
  });
});
