import { verifyCsrf } from '../auth/csrf.js';
import { recordAudit } from '../auth/audit.js';
import { verifyUserCredentials } from '../auth/users.js';
import { randomToken } from '../crypto/tokens.js';
import {
  generateTotpSecret,
  verifyTotp,
  formatTotpSecret,
  otpauthUri,
  generateRecoveryCodes,
  buildRecoveryCodes,
  unusedRecoveryCodeCount,
} from '../auth/totp.js';
import { formatDateTime } from '../util/format.js';
import { qrDataUrl } from '../util/qrcode.js';

export const MFA_SETUP_TTL_MS = 10 * 60 * 1000;

function loginRedirect(ctx, target = '/account/mfa') {
  return ctx.redirect('/login?continue=' + encodeURIComponent(target), 302);
}

/**
 * 账户中心 · 二次验证（TOTP）管理：
 *  - /account/mfa              状态与管理
 *  - /account/mfa/setup        设置向导（密钥 + otpauth 链接 + 6 位码确认）
 *  - /account/mfa/enable       确认开启并一次性展示恢复码
 *  - /account/mfa/disable      密码确认后关闭
 *  - /account/mfa/recovery-codes  密码确认后重新生成恢复码
 */
export function registerMfaRoutes(app, deps) {
  const { store, secretBox } = deps;
  /** 解密用户 MFA 密钥（兼容历史明文）。 */
  const plainSecret = (value) => secretBox.decrypt(value);

  function renderMfa(ctx, data = {}, status = 200) {
    const user = ctx.state.user;
    const mfa = user?.mfa?.enabled ? user.mfa : null;
    return ctx.renderPage('mfa', {
      title: '二次验证',
      enabled: Boolean(mfa),
      enabledAtText: mfa?.enabledAt ? formatDateTime(mfa.enabledAt) : null,
      recoveryLeft: mfa ? unusedRecoveryCodeCount(mfa) : 0,
      recoveryEmpty: Boolean(mfa) && unusedRecoveryCodeCount(mfa) === 0,
      recoveryLow: Boolean(mfa) && unusedRecoveryCodeCount(mfa) > 0 && unusedRecoveryCodeCount(mfa) <= 2,
      passkeys: store.find('webauthnCredentials', (c) => c.userId === user.id).map((c) => ({
        id: c.id,
        name: c.name,
        createdAtText: formatDateTime(c.createdAt),
        lastUsedText: c.lastUsedAt ? formatDateTime(c.lastUsedAt) : '',
      })),
      hasPasskeys: store.find('webauthnCredentials', (c) => c.userId === user.id).length > 0,
      error: data.error ?? null,
      notice: data.notice ?? null,
    }, { status });
  }

  function renderSetup(ctx, setup, error = null, status = 200) {
    const user = ctx.state.user;
    const secret = plainSecret(setup.secret);
    const uri = otpauthUri({ secret, account: user.email });
    return ctx.renderPage('mfa-setup', {
      title: '设置二次验证',
      secret,
      secretFormatted: formatTotpSecret(secret),
      otpauthUri: uri,
      // 零依赖 QR 编码：把 otpauth:// 链接渲染为二维码，验证器应用可直接扫码
      qrDataUrl: qrDataUrl(uri),
      setupId: setup.id,
      email: user.email,
      error,
    }, { status });
  }

  app.get('/account/mfa', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const notice = ctx.query.get('enabled') === '1'
      ? '二次验证已开启。'
      : ctx.query.get('disabled') === '1'
        ? '二次验证已关闭。'
        : null;
    return renderMfa(ctx, { notice });
  });

  app.post('/account/mfa/setup', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    if (user.mfa?.enabled) return ctx.redirect('/account/mfa', 303);
    store.removeWhere('mfaSetups', (item) => item.userId === user.id);
    const setup = store.insert('mfaSetups', {
      id: 'mfas_' + randomToken(16),
      userId: user.id,
      // 设置期间的临时密钥同样加密存储
      secret: secretBox.encrypt(generateTotpSecret()),
      expiresAt: new Date(Date.now() + MFA_SETUP_TTL_MS).toISOString(),
    });
    recordAudit(store, { type: 'account.mfa_setup_started', userId: user.id, ip: ctx.ip });
    return ctx.redirect('/account/mfa/setup?setup=' + encodeURIComponent(setup.id), 303);
  });

  app.get('/account/mfa/setup', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/account/mfa/setup');
    if (user.mfa?.enabled) return ctx.redirect('/account/mfa', 303);
    const setup = store.findOne('mfaSetups', (item) => item.userId === user.id && Date.parse(item.expiresAt) > Date.now());
    if (!setup) return ctx.redirect('/account/mfa', 303);
    return renderSetup(ctx, setup);
  });

  app.post('/account/mfa/enable', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    if (user.mfa?.enabled) return ctx.redirect('/account/mfa', 303);
    const setup = store.get('mfaSetups', String(body.setup_id ?? ''));
    if (!setup || setup.userId !== user.id || Date.parse(setup.expiresAt) <= Date.now()) {
      return renderMfa(ctx, { error: '设置会话已过期，请重新开始设置。' }, 400);
    }
    if (!verifyTotp(plainSecret(setup.secret), String(body.code ?? ''))) {
      return renderSetup(ctx, setup, '验证码不正确，请检查验证器应用的时间与密钥后重试。', 400);
    }
    const recoveryCodes = generateRecoveryCodes(8);
    store.update('users', user.id, {
      mfa: {
        enabled: true,
        // TOTP 密钥用 AES-256-GCM 加密存储（enc:v1:...）
        secret: setup.secret,
        recoveryCodes: buildRecoveryCodes(recoveryCodes),
        enabledAt: new Date().toISOString(),
      },
    });
    store.remove('mfaSetups', setup.id);
    recordAudit(store, { type: 'account.mfa_enabled', userId: user.id, ip: ctx.ip });
    return ctx.renderPage('mfa-recovery', {
      title: '保存恢复码',
      codes: recoveryCodes,
      notice: '二次验证已开启。请立即保存以下恢复码（仅显示一次）。',
      enabled: true,
    });
  });

  app.post('/account/mfa/disable', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    if (!user.mfa?.enabled) return ctx.redirect('/account/mfa', 303);
    const password = String(body.password ?? '');
    const ok = password ? await verifyUserCredentials(store, user.email, password) : false;
    if (!ok) return renderMfa(ctx, { error: '密码不正确，无法关闭二次验证。' }, 400);
    store.update('users', user.id, { mfa: null });
    store.removeWhere('mfaSetups', (item) => item.userId === user.id);
    recordAudit(store, { type: 'account.mfa_disabled', userId: user.id, ip: ctx.ip });
    return ctx.redirect('/account/mfa?disabled=1', 303);
  });

  app.post('/account/mfa/recovery-codes', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    if (!user.mfa?.enabled) return ctx.redirect('/account/mfa', 303);
    const password = String(body.password ?? '');
    const ok = password ? await verifyUserCredentials(store, user.email, password) : false;
    if (!ok) return renderMfa(ctx, { error: '密码不正确，无法重新生成恢复码。' }, 400);
    const recoveryCodes = generateRecoveryCodes(8);
    store.update('users', user.id, { mfa: { ...user.mfa, recoveryCodes: buildRecoveryCodes(recoveryCodes) } });
    recordAudit(store, { type: 'account.mfa_recovery_regenerated', userId: user.id, ip: ctx.ip });
    return ctx.renderPage('mfa-recovery', {
      title: '新的恢复码',
      codes: recoveryCodes,
      notice: '旧的恢复码已全部失效，请保存以下新的恢复码（仅显示一次）。',
      enabled: true,
    });
  });
}