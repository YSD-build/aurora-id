import { createLogger } from '../framework/logger.js';

/**
 * 可插拔邮件发送器：默认实现把邮件内容写到结构化日志（教学用，不真的发信）。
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
