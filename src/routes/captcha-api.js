import { captchaApiDoc } from '../docs/captcha-api-content.js';

/**
 * 公开的验证码 API 开放文档页（无需登录）。
 * 数据（端点 / 5 种题型 / 两种接入模式 / 示例 / 错误码 / 安全建议）在 src/docs/captcha-api-content.js。
 */
export function registerCaptchaApiDocsRoute(app, deps) {
  const { config } = deps;

  app.get('/captcha-api', async (ctx) => {
    ctx.renderPage('captcha-api', {
      title: '验证码 API',
      issuer: config.issuer,
      ...captchaApiDoc(config.issuer),
    });
  });
}
