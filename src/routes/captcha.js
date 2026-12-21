import { issueCaptcha, verifyCaptcha, verifyCaptchaForLogin } from '../captcha/captcha.js';

/**
 * 滑块验证码公共服务：
 * GET  /captcha/challenge?keyId=&keySecret=&clientId= → 挑战（含 imageUrl）
 * POST /captcha/verify   JSON { keyId, keySecret, id, answer } → { ok }
 */
export function registerCaptchaRoutes(app, deps) {
  const { store } = deps;

  app.get('/captcha/challenge', async (ctx) => {
    const keyId = ctx.query.get('keyId') ?? '';
    const keySecret = ctx.query.get('keySecret') ?? '';
    const clientId = ctx.query.get('clientId') ?? '';
    try {
      const challenge = issueCaptcha(store, { keyId, keySecret, clientId, ip: ctx.ip });
      ctx.set('Cache-Control', 'no-store');
      return ctx.json(challenge, 200);
    } catch (error) {
      ctx.set('Cache-Control', 'no-store');
      return ctx.json({ error: error.code ?? 'captcha_error', error_description: error.message }, 400);
    }
  });

  app.post('/captcha/verify', async (ctx) => {
    const contentType = String(ctx.header('content-type') ?? '').toLowerCase();
    let body;
    if (contentType.startsWith('application/json')) {
      body = await ctx.body();
    } else {
      body = await ctx.body();
    }
    const verifyFn = body.purpose === 'login' ? verifyCaptchaForLogin : verifyCaptcha;
    const captchaId = String(body.id ?? '');
    const ok = verifyFn(store, {
      keyId: String(body.keyId ?? ''),
      keySecret: String(body.keySecret ?? ''),
      id: captchaId,
      answer: body.answer,
      ip: ctx.ip,
    });
    // 仅在验证通过后返回缺口坐标（供前端做吸附动画）；失败时绝不返回
    let targetX;
    if (ok) {
      const record = store.get('captchaChallenges', captchaId);
      if (record) targetX = record.x;
    }
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(ok ? { ok: true, targetX } : { ok: false }, 200);
  });
}
