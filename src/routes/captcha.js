import { issueCaptcha, verifyCaptcha, verifyCaptchaForLogin } from '../captcha/captcha.js';
import { findVerifierByKeyId } from '../captcha/verifiers.js';

/**
 * 验证码开放 API（公共接口）：
 *   GET  /captcha/challenge?keyId=&keySecret=&clientId= → 挑战
 *   POST /captcha/verify   JSON { keyId, keySecret, id, answer, purpose? } → { ok, targetX? }
 * 认证模式：
 *   1) 服务端调用：keyId + keySecret
 *   2) 浏览器直连：keyId（不带 keySecret）+ Origin 必须命中验证器的 allowedOrigins 白名单
 * 浏览器直连时按验证器的 allowedOrigins 返回 CORS 头，并对 OPTIONS 预检返回 204。
 */

function applyCors(ctx, origin) {
  if (!origin) return;
  ctx.set('Access-Control-Allow-Origin', origin);
  ctx.set('Vary', 'Origin');
  ctx.set('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  ctx.set('Access-Control-Allow-Headers', 'Content-Type');
  ctx.set('Access-Control-Max-Age', '600');
}

function originAllowedForVerifier(verifier, origin) {
  return Boolean(origin) && (verifier?.settings?.allowedOrigins ?? []).includes(origin);
}

function anyOriginAllowed(store, config, origin) {
  if (!origin) return false;
  if ((config?.corsOrigins ?? []).includes(origin)) return true;
  return store.collection('captchaVerifiers').some((v) => (v.settings?.allowedOrigins ?? []).includes(origin));
}

export function registerCaptchaRoutes(app, deps) {
  const { store, config } = deps;

  // 预检：OPTIONS 没有 keyId（POST 的预检不带 body），因此只要 Origin 属于任意验证器的白名单（或全局 CORS 白名单）就放行
  const preflight = async (ctx) => {
    const origin = ctx.header('origin') ?? '';
    if (anyOriginAllowed(store, config, origin)) applyCors(ctx, origin);
    ctx.set('Allow', 'GET, POST, OPTIONS');
    ctx.empty(204);
  };
  app.options('/captcha/challenge', preflight);
  app.options('/captcha/verify', preflight);

  app.get('/captcha/challenge', async (ctx) => {
    const origin = ctx.header('origin') ?? '';
    const keyId = ctx.query.get('keyId') ?? '';
    const keySecret = ctx.query.get('keySecret') ?? '';
    const clientId = ctx.query.get('clientId') ?? '';
    // 已知验证器且 Origin 在白名单中 → 返回 CORS 头（包括错误响应，方便浏览器端读取错误信息）
    const verifier = findVerifierByKeyId(store, keyId);
    if (originAllowedForVerifier(verifier, origin)) applyCors(ctx, origin);
    try {
      const challenge = issueCaptcha(store, { keyId, keySecret, clientId, ip: ctx.ip, origin });
      ctx.set('Cache-Control', 'no-store');
      return ctx.json(challenge, 200);
    } catch (error) {
      ctx.set('Cache-Control', 'no-store');
      return ctx.json({ error: error.code ?? 'captcha_error', error_description: error.message }, 400);
    }
  });

  app.post('/captcha/verify', async (ctx) => {
    const body = await ctx.body();
    const origin = ctx.header('origin') ?? '';
    const keyId = String(body.keyId ?? '');
    const verifier = findVerifierByKeyId(store, keyId);
    if (originAllowedForVerifier(verifier, origin)) applyCors(ctx, origin);
    const verifyFn = body.purpose === 'login' ? verifyCaptchaForLogin : verifyCaptcha;
    const captchaId = String(body.id ?? '');
    const ok = verifyFn(store, {
      keyId,
      keySecret: String(body.keySecret ?? ''),
      id: captchaId,
      answer: body.answer,
      ip: ctx.ip,
      origin,
    });
    // 仅在验证通过后返回缺口坐标（供前端做吸附动画）；失败时绝不返回
    let targetX;
    if (ok) {
      const record = store.get('captchaChallenges', captchaId);
      if (record && record.type !== 'math' && record.type !== 'rotate' && !['click', 'icon'].includes(record.type)) targetX = record.x;
    }
    ctx.set('Cache-Control', 'no-store');
    return ctx.json(ok ? { ok: true, targetX } : { ok: false }, 200);
  });
}
