import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeQr, renderQrSvg, qrDataUrl } from '../src/util/qrcode.js';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';
import { totpCode, generateTotpSecret } from '../src/auth/totp.js';

const password = 'QrPassw0rd!2026';

describe('零依赖 QR 编码与 MFA 二维码', () => {
  test('矩阵尺寸与版本匹配，含三个定位图案与暗模块', () => {
    const { grid, size, version } = encodeQr('hello');
    assert.equal(size, 21);
    assert.equal(version, 1);
    assert.equal(grid.length, 21);
    // 三个定位图案：7×7 外框 + 3×3 中心
    for (const [cx, cy] of [[0, 0], [14, 0], [0, 14]]) {
      assert.equal(grid[cy][cx], true, '定位图案外框');
      assert.equal(grid[cy + 1][cx + 1], false, '定位图案内白环');
      assert.equal(grid[cy + 3][cx + 3], true, '定位图案中心');
    }
    // 时序图案：第 6 行/列交替
    assert.equal(grid[6][8], true);
    assert.equal(grid[6][9], false);
  });

  test('版本随长度增长，超长抛出明确错误', () => {
    assert.equal(encodeQr('a'.repeat(20)).version, 2);
    assert.equal(encodeQr('a'.repeat(130)).version, 8);
    assert.equal(encodeQr('a'.repeat(160)).version, 9);
    assert.throws(() => encodeQr('a'.repeat(300)), /QR 数据过长/);
  });

  test('SVG 与 data URL 输出结构正确', () => {
    const svg = renderQrSvg('https://example.com');
    assert.match(svg, /^<svg /);
    assert.ok(svg.includes('<path d="M'));
    assert.ok(svg.includes('shape-rendering="crispEdges"'));
    const url = qrDataUrl('https://example.com');
    assert.ok(url.startsWith('data:image/svg+xml;base64,'));
    const decoded = Buffer.from(url.slice('data:image/svg+xml;base64,'.length), 'base64').toString('utf8');
    assert.match(decoded, /^<svg /);
  });

  test('相同输入输出稳定，不同输入矩阵不同', () => {
    assert.equal(encodeQr('abc').grid.flat().join(''), encodeQr('abc').grid.flat().join(''));
    assert.notEqual(encodeQr('abc').grid.flat().join(''), encodeQr('abd').grid.flat().join(''));
  });

  test('MFA 设置页展示二维码（data URL）与手动密钥', async () => {
    const app = await startAurora();
    try {
      const user = await makeUser(app.store, { email: 'qr-user@example.test', password, name: '二维码用户' });
      const browser = new TestBrowser(app.base);
      const { html } = await browser.page('/login');
      await browser.request('/login', { method: 'POST', form: { _csrf: extractHidden(html, '_csrf'), continue: '/account/mfa', email: user.email, password } });
      const { html: mfaHtml } = await browser.page('/account/mfa');
      const setup = await browser.request('/account/mfa/setup', { method: 'POST', form: { _csrf: extractHidden(mfaHtml, '_csrf') } });
      assert.equal(setup.status, 303);
      const setupPage = await browser.page(setup.headers.get('location'));
      assert.equal(setupPage.res.status, 200);
      assert.ok(setupPage.html.includes('class="mfa-qr"'), '应包含二维码图片');
      assert.ok(setupPage.html.includes('data:image/svg+xml;base64,'), '二维码应为 SVG data URL');
      assert.ok(setupPage.html.includes('id="mfa-secret"'), '仍保留手动密钥');
      // 用密钥计算动态码仍可完成开启
      const secret = /id="mfa-secret">([^<]+)</.exec(setupPage.html)[1].replace(/\s+/g, '');
      const setupId = extractHidden(setupPage.html, 'setup_id');
      const enable = await browser.request('/account/mfa/enable', { method: 'POST', form: { _csrf: extractHidden(setupPage.html, '_csrf'), setup_id: setupId, code: totpCode(secret) } });
      assert.equal(enable.status, 200);
      assert.ok(app.store.get('users', user.id).mfa.enabled);
    } finally {
      await app.close();
    }
  });
});
