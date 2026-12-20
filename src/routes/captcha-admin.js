import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { recordAudit } from '../auth/audit.js';
import {
  listVerifiers, checkVerifierQuota, createVerifier, updateVerifier,
  rotateKeySecret, findVerifierByKeyId,
  MAX_VERIFIERS_PER_USER, normalizeSettings,
} from '../captcha/verifiers.js';

function loginRedirect(ctx) {
  return ctx.redirect('/login?continue=' + encodeURIComponent(ctx.path), 302);
}

/** 验证码验证器管理：每用户最多 5 个，一个验证器绑定一个客户端。 */
export function registerCaptchaAdminRoutes(app, deps) {
  const { store } = deps;

  const viewModel = (v) => {
    const client = store.get('clients', v.clientId) ?? store.findOne('clients', (c) => c.clientId === v.clientId);
    return {
      id: v.id,
      keyId: v.keyId,
      name: v.name,
      clientName: client?.name ?? v.clientId,
      clientId: v.clientId,
      imageUrl: v.imageUrl ?? '',
      imageUrlText: v.imageUrl ?? '',
      settingsText: JSON.stringify(v.settings ?? {}, null, 2),
      tolerance: v.settings?.tolerance ?? 8,
      ttlSeconds: v.settings?.ttlSeconds ?? 300,
      difficulty: v.settings?.difficulty ?? 3,
      whitelistText: (v.settings?.whitelistIPs ?? []).join('\n'),
      blacklistText: (v.settings?.blacklistIPs ?? []).join('\n'),
      enabled: v.settings?.enabled !== false,
      createdAtText: v.createdAt,
      editUrl: '/captcha/verifiers/' + v.id,
      rotateAction: '/captcha/verifiers/' + v.id + '/rotate',
      deleteAction: '/captcha/verifiers/' + v.id + '/delete',
    };
  };

  app.get('/captcha/verifiers', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const items = listVerifiers(store, user.id).map(viewModel);
    const clients = store.find('clients', (c) => c.ownerUserId === user.id);
    ctx.renderPage('verifiers', {
      title: '验证码验证器',
      items,
      canCreate: checkVerifierQuota(store, user.id),
      maxVerifiers: MAX_VERIFIERS_PER_USER,
      clients: clients.map((c) => ({ id: c.id, clientId: c.clientId, name: c.name })),
      secret: null,
    });
  });

  app.get('/captcha/verifiers/new', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    if (!checkVerifierQuota(store, user.id)) {
      throw new HttpError(400, '验证器数量已达上限（每账户最多 ' + MAX_VERIFIERS_PER_USER + ' 个）', { code: 'quota_exceeded' });
    }
    const clients = store.find('clients', (c) => c.ownerUserId === user.id).filter((c) => {
      return !store.findOne('captchaVerifiers', (v) => v.clientId === c.clientId);
    });
    ctx.renderPage('verifier-form', {
      title: '创建验证器',
      isEdit: false,
      formAction: '/captcha/verifiers',
      verifier: { name: '', clientId: '', imageUrl: '', settingsText: '' },
      clients: clients.map((c) => ({ clientId: c.clientId, name: c.name })),
      error: null,
    });
  });

  app.post('/captcha/verifiers', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    try {
      const client = store.findOne('clients', (c) => c.clientId === String(body.clientId ?? '') && c.ownerUserId === user.id);
      if (!client) throw new Error('请选择你自己的客户端');
      let settings = {};
      if (String(body.settingsText ?? '').trim()) settings = JSON.parse(String(body.settingsText));
      const { verifier, keySecret } = createVerifier(store, {
        ownerUserId: user.id,
        clientId: client.clientId,
        name: String(body.name ?? ''),
        imageUrl: String(body.imageUrl ?? ''),
        settings,
      });
      recordAudit(store, { type: 'captcha.verifier_created', userId: user.id, clientId: client.clientId, ip: ctx.ip });
      ctx.renderPage('verifiers', {
        title: '验证码验证器',
        items: listVerifiers(store, user.id).map(viewModel),
        canCreate: checkVerifierQuota(store, user.id),
        maxVerifiers: MAX_VERIFIERS_PER_USER,
        clients: store.find('clients', (c) => c.ownerUserId === user.id).map((c) => ({ id: c.id, clientId: c.clientId, name: c.name })),
        secret: { keyId: verifier.keyId, keySecret },
      });
      return ctx;
    } catch (error) {
      const clients = store.find('clients', (c) => c.ownerUserId === user.id).map((c) => ({ clientId: c.clientId, name: c.name }));
      return ctx.renderPage('verifier-form', {
        title: '创建验证器', isEdit: false, formAction: '/captcha/verifiers',
        verifier: { name: String(body.name ?? ''), clientId: String(body.clientId ?? ''), imageUrl: String(body.imageUrl ?? ''), settingsText: String(body.settingsText ?? '') },
        clients, error: error.message,
      }, { status: 400 });
    }
  });

  app.get('/captcha/verifiers/:id', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const v = store.get('captchaVerifiers', ctx.params.id);
    if (!v || v.ownerUserId !== user.id) throw new HttpError(404, '验证器不存在', { code: 'not_found' });
    const vm = viewModel(v);
    ctx.renderPage('verifier-form', {
      title: '编辑验证器',
      isEdit: true,
      formAction: '/captcha/verifiers/' + v.id,
      verifier: { name: v.name, clientId: v.clientId, imageUrl: v.imageUrl ?? '', settingsText: JSON.stringify(v.settings ?? {}, null, 2) },
      clients: [{ clientId: v.clientId, name: vm.clientName }],
      keyId: v.keyId,
      error: null,
    });
  });

  app.post('/captcha/verifiers/:id', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const v = store.get('captchaVerifiers', ctx.params.id);
    if (!v || v.ownerUserId !== user.id) throw new HttpError(404, '验证器不存在', { code: 'not_found' });
    try {
      let settings = {};
      if (String(body.settingsText ?? '').trim()) settings = JSON.parse(String(body.settingsText));
      updateVerifier(store, v, { name: String(body.name ?? ''), imageUrl: String(body.imageUrl ?? ''), settings });
      recordAudit(store, { type: 'captcha.verifier_updated', userId: user.id, clientId: v.clientId, ip: ctx.ip });
      return ctx.redirect('/captcha/verifiers', 303);
    } catch (error) {
      const vm = viewModel(v);
      return ctx.renderPage('verifier-form', {
        title: '编辑验证器', isEdit: true, formAction: '/captcha/verifiers/' + v.id,
        verifier: { name: String(body.name ?? ''), clientId: v.clientId, imageUrl: String(body.imageUrl ?? ''), settingsText: String(body.settingsText ?? '') },
        clients: [{ clientId: v.clientId, name: vm.clientName }], keyId: v.keyId, error: error.message,
      }, { status: 400 });
    }
  });

  app.post('/captcha/verifiers/:id/rotate', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const v = store.get('captchaVerifiers', ctx.params.id);
    if (!v || v.ownerUserId !== user.id) throw new HttpError(404, '验证器不存在', { code: 'not_found' });
    const keySecret = rotateKeySecret(store, v);
    recordAudit(store, { type: 'captcha.key_rotated', userId: user.id, clientId: v.clientId, ip: ctx.ip });
    ctx.renderPage('verifiers', {
      title: '验证码验证器',
      items: listVerifiers(store, user.id).map(viewModel),
      canCreate: checkVerifierQuota(store, user.id),
      maxVerifiers: MAX_VERIFIERS_PER_USER,
      clients: store.find('clients', (c) => c.ownerUserId === user.id).map((c) => ({ id: c.id, clientId: c.clientId, name: c.name })),
      secret: { keyId: v.keyId, keySecret, rotate: true },
    });
  });

  app.post('/captcha/verifiers/:id/delete', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const v = store.get('captchaVerifiers', ctx.params.id);
    if (!v || v.ownerUserId !== user.id) throw new HttpError(404, '验证器不存在', { code: 'not_found' });
    store.remove('captchaVerifiers', v.id);
    recordAudit(store, { type: 'captcha.verifier_deleted', userId: user.id, clientId: v.clientId, ip: ctx.ip });
    return ctx.redirect('/captcha/verifiers', 303);
  });
}
