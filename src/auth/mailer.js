import net from 'node:net';
import tls from 'node:tls';
import { createLogger } from '../framework/logger.js';

/**
 * 可插拔邮件发送器。
 *  - createConsoleMailer：默认实现，把邮件内容写到结构化日志（教学 / 本地开发用，不真的发信）
 *  - createSmtpMailer：零依赖 SMTP 客户端（node:net / node:tls），支持 STARTTLS 与 AUTH LOGIN / PLAIN
 * 生产环境可通过 createAuroraApp({ mailer }) 注入自己的实现，接口须含 sendMail({to, subject, text, html})。
 */
export function createConsoleMailer(options = {}) {
  const logger = options.logger ?? createLogger({ service: 'aurora-mailer' }, { level: options.level ?? 'info' });
  return {
    async sendMail(message) {
      logger.info('mail.outbox', {
        to: String(message.to ?? '').replace(/[<>\r\n]/g, ''),
        subject: String(message.subject ?? ''),
        text: String(message.text ?? ''),
        htmlLength: String(message.html ?? '').length,
      });
      return { delivered: true, mode: 'console' };
    },
  };
}

/** 默认单例；注入自定义 mailer 时它不会被使用。 */
export const consoleMailer = createConsoleMailer();

/** RFC 2047 编码：非 ASCII 的头部字段用 =?UTF-8?B?…?= */
function encodeHeader(value) {
  const text = String(value ?? '').replace(/[\r\n]+/g, ' ').trim();
  if (/^[\x20-\x7e]*$/.test(text)) return text;
  return '=?UTF-8?B?' + Buffer.from(text, 'utf8').toString('base64') + '?=';
}

function encodeAddress(value) {
  return String(value ?? '').replace(/[<>\r\n]/g, '').trim();
}

function mailboxOf(value) {
  const match = /<([^>]+)>/.exec(String(value ?? ''));
  return (match ? match[1] : String(value ?? '')).trim();
}

/** 构造 RFC 5322 邮件正文（UTF-8 正文用 base64，避免 8BITMIME / 点号转义问题）。 */
export function buildMimeMessage({ from, to, subject, text, html }) {
  const body = html || text || '';
  const contentType = html ? 'text/html; charset=UTF-8' : 'text/plain; charset=UTF-8';
  const encoded = Buffer.from(String(body), 'utf8').toString('base64').replace(/(.{76})/g, '$1\r\n');
  return [
    'From: ' + from,
    'To: ' + to,
    'Subject: ' + encodeHeader(subject),
    'Date: ' + new Date().toUTCString(),
    'MIME-Version: 1.0',
    'Content-Type: ' + contentType,
    'Content-Transfer-Encoding: base64',
    '',
    encoded,
  ].join('\r\n');
}

/**
 * 零依赖 SMTP 客户端。选项来自 config.smtp（或显式 options）。
 * 支持：隐式 TLS（secure=true）、STARTTLS 升级、AUTH LOGIN / AUTH PLAIN。
 */
export function createSmtpMailer(options = {}) {
  const host = options.host;
  const port = Number(options.port ?? 587);
  const secure = Boolean(options.secure);
  const user = options.user ?? '';
  const pass = options.pass ?? '';
  const from = options.from ?? (user ? 'Aurora ID <' + user + '>' : 'Aurora ID <no-reply@localhost>');
  const timeoutMs = options.timeoutMs ?? 10_000;
  const rejectUnauthorized = options.rejectUnauthorized !== false;
  const logger = options.logger ?? createLogger({ service: 'aurora-smtp' }, { level: options.level ?? 'info' });

  if (!host) throw new Error('createSmtpMailer 需要 host');

  return {
    async sendMail(message) {
      const to = encodeAddress(message.to);
      const mime = buildMimeMessage({
        from,
        to,
        subject: message.subject,
        text: message.text,
        html: message.html,
      });
      await sendSmtp({ host, port, secure, user, pass, from, to, mime, timeoutMs, rejectUnauthorized });
      logger.info('mail.sent', { to, subject: String(message.subject ?? '') });
      return { delivered: true, mode: 'smtp' };
    },
  };
}

/** 与 SMTP 服务器进行一次完整会话：EHLO → (STARTTLS) → AUTH → MAIL/RCPT/DATA → QUIT。 */
export function sendSmtp({ host, port, secure, user, pass, from, to, mime, timeoutMs = 10_000, rejectUnauthorized = true }) {
  return new Promise((resolve, reject) => {
    let socket;
    let buffer = '';
    let settled = false;
    const finish = (error) => {
      if (settled) return;
      settled = true;
      try { socket?.end(); } catch { /* ignore */ }
      clearTimeout(timer);
      if (error) reject(error);
      else resolve();
    };
    const timer = setTimeout(() => finish(new Error('SMTP 超时')), timeoutMs);

    /** 读取一条完整响应（多行响应如 250-... 需要读到 "250 " 为止，并返回完整文本供能力检测）。 */
    const readResponse = (expected) => new Promise((resolveLine, rejectLine) => {
      const tryParse = () => {
        let pos = 0;
        const lines = [];
        while (true) {
          const idx = buffer.indexOf('\r\n', pos);
          if (idx < 0) return false; // 响应不完整，等待更多数据
          const line = buffer.slice(pos, idx);
          lines.push(line);
          pos = idx + 2;
          if (/^\d{3}-/.test(line)) continue; // 多行响应的中间行
          buffer = buffer.slice(pos);
          const code = Number(line.slice(0, 3));
          socket.off('data', onData);
          if (code !== expected) rejectLine(new Error('SMTP 响应异常: ' + lines.join(' | ')));
          else resolveLine(lines.join('\n'));
          return true;
        }
      };
      const onData = () => { tryParse(); };
      if (!tryParse()) socket.on('data', onData);
    });

    const write = (text) => new Promise((res, rej) => {
      socket.write(text, (err) => (err ? rej(err) : res()));
    });

    const attach = (sock) => {
      socket = sock;
      socket.setEncoding('utf8');
      socket.on('data', (chunk) => { buffer += chunk; });
      socket.on('error', (error) => finish(error));
      socket.on('close', () => { if (!settled) finish(new Error('SMTP 连接已关闭')); });
    };

    const session = async () => {
      await readResponse(220);
      await write('EHLO aurora-id.local\r\n');
      let ehlo = await readResponse(250);
      if (!secure && /STARTTLS/i.test(ehlo)) {
        await write('STARTTLS\r\n');
        await readResponse(220);
        const plain = socket;
        plain.removeAllListeners('data');
        socket = await upgradeTls(plain, host, rejectUnauthorized);
        socket.setEncoding('utf8');
        socket.on('data', (chunk) => { buffer += chunk; });
        socket.on('error', (error) => finish(error));
        socket.on('close', () => { if (!settled) finish(new Error('SMTP 连接已关闭')); });
        await write('EHLO aurora-id.local\r\n');
        ehlo = await readResponse(250);
      }
      if (user) {
        if (/AUTH[^\r\n]*LOGIN/i.test(ehlo)) {
          await write('AUTH LOGIN\r\n');
          await readResponse(334);
          await write(Buffer.from(user, 'utf8').toString('base64') + '\r\n');
          await readResponse(334);
          await write(Buffer.from(pass, 'utf8').toString('base64') + '\r\n');
          await readResponse(235);
        } else if (/AUTH[^\r\n]*PLAIN/i.test(ehlo)) {
          await write('AUTH PLAIN ' + Buffer.from('\u0000' + user + '\u0000' + pass, 'utf8').toString('base64') + '\r\n');
          await readResponse(235);
        } else {
          throw new Error('SMTP 服务器不支持 AUTH');
        }
      }
      await write('MAIL FROM:<' + mailboxOf(from) + '>\r\n');
      await readResponse(250);
      await write('RCPT TO:<' + mailboxOf(to) + '>\r\n');
      await readResponse(250);
      await write('DATA\r\n');
      await readResponse(354);
      await write(mime + '\r\n.\r\n');
      await readResponse(250);
      await write('QUIT\r\n');
      try { await readResponse(221); } catch { /* 服务器可能直接断开 */ }
    };

    const connect = () => {
      const sock = secure
        ? tls.connect({ host, port, servername: host, rejectUnauthorized })
        : net.connect({ host, port });
      attach(sock);
    };
    connect();
    session().then(() => finish()).catch((error) => finish(error));
  });
}

/** 把明文 socket 升级为 TLS。 */
function upgradeTls(socket, host, rejectUnauthorized = true) {
  return new Promise((resolve, reject) => {
    const secured = tls.connect({ socket, servername: host, rejectUnauthorized });
    secured.once('secureConnect', () => resolve(secured));
    secured.once('error', reject);
  });
}
