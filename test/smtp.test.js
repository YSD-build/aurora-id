import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { createSmtpMailer, buildMimeMessage } from '../src/auth/mailer.js';
import { startAurora, makeUser, TestBrowser, extractHidden } from './helpers.js';

/** 本地模拟 SMTP 服务器（明文），记录收到的命令与邮件内容。 */
function startFakeSmtp(options = {}) {
  const state = { commands: [], auth: null, from: null, to: [], data: null, authStep: null };
  const server = net.createServer((socket) => {
    socket.setEncoding('utf8');
    let buffer = '';
    let inData = false;
    let dataLines = [];
    socket.write('220 fake.smtp ESMTP\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk;
      let idx;
      while ((idx = buffer.indexOf('\r\n')) >= 0) {
        const line = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        if (inData) {
          if (line === '.') {
            inData = false;
            state.data = dataLines.join('\r\n');
            dataLines = [];
            socket.write('250 OK\r\n');
          } else {
            dataLines.push(line);
          }
          continue;
        }
        if (state.authStep === 'user') {
          state.auth = { user: Buffer.from(line, 'base64').toString('utf8') };
          state.authStep = 'pass';
          socket.write('334 UGFzc3dvcmQ6\r\n');
          continue;
        }
        if (state.authStep === 'pass') {
          state.auth.pass = Buffer.from(line, 'base64').toString('utf8');
          state.authStep = null;
          socket.write('235 OK\r\n');
          continue;
        }
        state.commands.push(line);
        const upper = line.toUpperCase();
        if (upper.startsWith('EHLO')) {
          const lines = ['250-fake.smtp'];
          if (options.auth) lines.push('250-AUTH LOGIN PLAIN');
          lines.push('250 OK');
          socket.write(lines.join('\r\n') + '\r\n');
        } else if (upper.startsWith('AUTH LOGIN')) {
          state.authStep = 'user';
          socket.write('334 VXNlcm5hbWU6\r\n');
        } else if (upper.startsWith('MAIL FROM')) {
          state.from = line.slice(10);
          socket.write('250 OK\r\n');
        } else if (upper.startsWith('RCPT TO')) {
          state.to.push(line.slice(8));
          if (options.rejectRcpt) socket.write('550 5.1.1 No such user\r\n');
          else socket.write('250 OK\r\n');
        } else if (upper === 'DATA') {
          inData = true;
          socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 Bye\r\n');
          socket.end();
        } else {
          socket.write('500 Unknown\r\n');
        }
      }
    });
    socket.on('error', () => {});
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ port: server.address().port, state, close: () => new Promise((r) => server.close(r)) });
    });
  });
}

function decodeBody(mime) {
  const split = mime.indexOf('\r\n\r\n');
  return Buffer.from(mime.slice(split + 4).replace(/\r\n/g, ''), 'base64').toString('utf8');
}

describe('SMTP 邮件发送器（零依赖）', () => {
  test('无认证服务器：完成 EHLO → MAIL/RCPT/DATA → QUIT，邮件内容正确编码', async () => {
    const server = await startFakeSmtp();
    try {
      const mailer = createSmtpMailer({ host: '127.0.0.1', port: server.port, from: 'Aurora ID <no-reply@aurora.test>', timeoutMs: 5000, level: 'silent' });
      const result = await mailer.sendMail({ to: 'alice@example.test', subject: '重置你的 Aurora ID 密码', text: '请打开 https://sso.example.com/reset-password?token=abc' });
      assert.equal(result.delivered, true);
      assert.equal(result.mode, 'smtp');
      assert.ok(server.state.commands.some((c) => c.startsWith('EHLO')));
      assert.ok(server.state.commands.some((c) => c.startsWith('MAIL FROM:<no-reply@aurora.test>')));
      assert.ok(server.state.commands.some((c) => c.startsWith('RCPT TO:<alice@example.test>')));
      assert.ok(server.state.data, '应收到邮件正文');
      assert.match(server.state.data, /Subject: =\?UTF-8\?B\?/, '中文主题应做 RFC 2047 编码');
      assert.match(server.state.data, /Content-Transfer-Encoding: base64/);
      assert.equal(decodeBody(server.state.data), '请打开 https://sso.example.com/reset-password?token=abc');
    } finally {
      await server.close();
    }
  });

  test('AUTH LOGIN：使用用户名密码认证', async () => {
    const server = await startFakeSmtp({ auth: true });
    try {
      const mailer = createSmtpMailer({ host: '127.0.0.1', port: server.port, user: 'smtp-user', pass: 'smtp-pass', from: 'Aurora ID <no-reply@aurora.test>', timeoutMs: 5000, level: 'silent' });
      await mailer.sendMail({ to: 'bob@example.test', subject: 'Test', text: 'hello' });
      assert.deepEqual(server.state.auth, { user: 'smtp-user', pass: 'smtp-pass' });
      assert.ok(server.state.commands.some((c) => c.startsWith('AUTH LOGIN')));
    } finally {
      await server.close();
    }
  });

  test('服务器拒绝收件人时抛错', async () => {
    const server = await startFakeSmtp({ rejectRcpt: true });
    try {
      const mailer = createSmtpMailer({ host: '127.0.0.1', port: server.port, from: 'Aurora ID <no-reply@aurora.test>', timeoutMs: 5000, level: 'silent' });
      await assert.rejects(() => mailer.sendMail({ to: 'nobody@example.test', subject: 'x', text: 'y' }), /SMTP 响应异常|550/);
    } finally {
      await server.close();
    }
  });

  test('buildMimeMessage：HTML 邮件与纯文本邮件', () => {
    const text = buildMimeMessage({ from: 'a@b.c', to: 'd@e.f', subject: 'Hi', text: 'plain body' });
    assert.match(text, /Content-Type: text\/plain/);
    assert.equal(decodeBody(text), 'plain body');
    const html = buildMimeMessage({ from: 'a@b.c', to: 'd@e.f', subject: 'Hi', html: '<p>hi</p>', text: 'ignored' });
    assert.match(html, /Content-Type: text\/html/);
    assert.equal(decodeBody(html), '<p>hi</p>');
  });

  test('配置了 SMTP_HOST 时应用改用 SMTP 邮件器；否则仍是 console', async () => {
    const server = await startFakeSmtp();
    try {
      const app = await startAurora({ smtpHost: '127.0.0.1', smtpPort: server.port, smtpFrom: 'Aurora ID <no-reply@aurora.test>' });
      try {
        assert.equal(app.aurora.deps.mailer.sendMail.length, 1);
        // 触发一次找回密码，验证邮件通过 SMTP 发出
        const user = await makeUser(app.store, { email: 'smtp-user@example.test', password: 'Passw0rd!2026', name: 'SMTP' });
        const browser = new TestBrowser(app.base);
        const { html } = await browser.page('/forgot-password');
        const csrf = extractHidden(html, '_csrf');
        const res = await browser.request('/forgot-password', { method: 'POST', form: { _csrf: csrf, email: user.email } });
        assert.equal(res.status, 200);
        await new Promise((r) => setTimeout(r, 200));
        assert.ok(server.state.data, '找回密码邮件应通过 SMTP 发出');
        assert.match(decodeBody(server.state.data), /reset-password\?token=/);
        assert.ok(server.state.to.includes('<smtp-user@example.test>'));
      } finally {
        await app.close();
      }
    } finally {
      await server.close();
    }
  });

  test('未配置 SMTP 时默认 console 邮件器（不发信）', async () => {
    const app = await startAurora();
    try {
      const result = await app.aurora.deps.mailer.sendMail({ to: 'x@example.test', subject: 's', text: 't' });
      assert.equal(result.mode, 'console');
    } finally {
      await app.close();
    }
  });
});
