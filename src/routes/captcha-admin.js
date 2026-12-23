import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { recordAudit } from '../auth/audit.js';
import {
  listVerifiers, checkVerifierQuota, createVerifier, updateVerifier,
  rotateKeySecret, findVerifierByKeyId,
  MAX_VERIFIERS_PER_USER, normalizeSettings,
} from '../captcha/verifiers.js';
import { usageSummary, mergeSummaries, recentUsages, buildChartModel, USAGE_TYPE_LABELS } from '../captcha/usage.js';
import { formatDateTime } from '../util/format.js';

export const VERIFIER_TYPE_LABELS = {
  slider: '滑块拼图',
  click: '文字点选',
  rotate: '旋转验证',
  math: '算术验证',
  icon: '图标点选',
};
function verifierTypeOptions(selected) {
  return Object.entries(VERIFIER_TYPE_LABELS).map(([value, label]) => ({ value, label, selected: value === selected }));
}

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
      typeLabel: VERIFIER_TYPE_LABELS[v.settings?.type ?? 'slider'] ?? '滑块拼图',
      allowedOriginsText: (v.settings?.allowedOrigins ?? []).join('\n'),
      allowedOriginsSummary: (v.settings?.allowedOrigins ?? []).join(', '),
      tolerance: v.settings?.tolerance ?? 8,
      ttlSeconds: v.settings?.ttlSeconds ?? 300,
      difficulty: v.settings?.difficulty ?? 3,
      whitelistText: (v.settings?.whitelistIPs ?? []).join('\n'),
      blacklistText: (v.settings?.blacklistIPs ?? []).join('\n'),
      enabled: v.settings?.enabled !== false,
      createdAtText: v.createdAt,
      editUrl: '/captcha/verifiers/' + v.id,
      usageUrl: '/captcha/verifiers/' + v.id + '/usage',
      rotateAction: '/captcha/verifiers/' + v.id + '/rotate',
      deleteAction: '/captcha/verifiers/' + v.id + '/delete',
      usage: usageSummary(store, v.id),
    };
  };

  const renderVerifiers = (ctx, secret = null) => {
    const user = ctx.state.user;
    const items = listVerifiers(store, user.id).map(viewModel);
    const summary = mergeSummaries(items.map((item) => item.usage));
    return ctx.renderPage('verifiers', {
      title: '验证码验证器',
      items,
      summary,
      verifierCount: items.length,
      canCreate: checkVerifierQuota(store, user.id),
      maxVerifiers: MAX_VERIFIERS_PER_USER,
      clients: store.find('clients', (c) => c.ownerUserId === user.id).map((c) => ({ id: c.id, clientId: c.clientId, name: c.name })),
      secret,
    });
  };

  app.get('/captcha/verifiers', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    return renderVerifiers(ctx);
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
      verifier: { name: '', clientId: '', imageUrl: '', settingsText: '', allowedOriginsText: '' },
      typeOptions: verifierTypeOptions('slider'),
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
      if (body.type) settings.type = String(body.type);
      if (body.allowedOrigins !== undefined) settings.allowedOrigins = String(body.allowedOrigins);
      const { verifier, keySecret } = createVerifier(store, {
        ownerUserId: user.id,
        clientId: client.clientId,
        name: String(body.name ?? ''),
        imageUrl: String(body.imageUrl ?? ''),
        settings,
      });
      recordAudit(store, { type: 'captcha.verifier_created', userId: user.id, clientId: client.clientId, ip: ctx.ip });
      return renderVerifiers(ctx, { keyId: verifier.keyId, keySecret });
    } catch (error) {
      const clients = store.find('clients', (c) => c.ownerUserId === user.id).map((c) => ({ clientId: c.clientId, name: c.name }));
      return ctx.renderPage('verifier-form', {
        title: '创建验证器', isEdit: false, formAction: '/captcha/verifiers',
        verifier: { name: String(body.name ?? ''), clientId: String(body.clientId ?? ''), imageUrl: String(body.imageUrl ?? ''), settingsText: String(body.settingsText ?? ''), allowedOriginsText: String(body.allowedOrigins ?? '') },
        typeOptions: verifierTypeOptions(String(body.type ?? 'slider')),
        clients, error: error.message,
      }, { status: 400 });
    }
  });

  app.get('/captcha/verifiers/:id/usage', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx);
    const v = store.get('captchaVerifiers', ctx.params.id);
    if (!v || v.ownerUserId !== user.id) throw new HttpError(404, '验证器不存在', { code: 'not_found' });
    const client = store.get('clients', v.clientId) ?? store.findOne('clients', (c) => c.clientId === v.clientId);
    const summary = usageSummary(store, v.id);
    const chart = buildChartModel(summary);
    const usages = recentUsages(store, v.id, 50).map((item) => ({
      atText: formatDateTime(item.at),
      typeLabel: USAGE_TYPE_LABELS[item.type] ?? item.type,
      badgeClass: item.type === 'pass' ? 'badge-success' : item.type === 'fail' ? 'badge-danger' : item.type === 'bypass' ? 'badge-muted' : 'badge-info',
      ip: item.ip || '—',
      challengeId: item.challengeId ? item.challengeId.slice(0, 12) + '…' : '—',
    }));
    ctx.renderPage('verifier-usage', {
      title: v.name + ' · 用量',
      verifier: {
        id: v.id,
        name: v.name,
        keyId: v.keyId,
        clientName: client?.name ?? v.clientId,
        clientId: v.clientId,
        enabled: v.settings?.enabled !== false,
        editUrl: '/captcha/verifiers/' + v.id,
      },
      summary,
      chartWidth: chart.width,
      chartHeight: chart.height,
      chartBaseY: chart.baseY,
      chartDays: chart.days,
      hasChart: summary.totalIssues + summary.totalPass + summary.totalFail + summary.totalBypass > 0,
      usages,
      hasUsages: usages.length > 0,
    });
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
      verifier: { name: v.name, clientId: v.clientId, imageUrl: v.imageUrl ?? '', settingsText: JSON.stringify(v.settings ?? {}, null, 2), allowedOriginsText: (v.settings?.allowedOrigins ?? []).join('\n') },
      typeOptions: verifierTypeOptions(v.settings?.type ?? 'slider'),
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
      if (body.type) settings.type = String(body.type);
      if (body.allowedOrigins !== undefined) settings.allowedOrigins = String(body.allowedOrigins);
      updateVerifier(store, v, { name: String(body.name ?? ''), imageUrl: String(body.imageUrl ?? ''), settings });
      recordAudit(store, { type: 'captcha.verifier_updated', userId: user.id, clientId: v.clientId, ip: ctx.ip });
      return ctx.redirect('/captcha/verifiers', 303);
    } catch (error) {
      const vm = viewModel(v);
      return ctx.renderPage('verifier-form', {
        title: '编辑验证器', isEdit: true, formAction: '/captcha/verifiers/' + v.id,
        verifier: { name: String(body.name ?? ''), clientId: v.clientId, imageUrl: String(body.imageUrl ?? ''), settingsText: String(body.settingsText ?? ''), allowedOriginsText: String(body.allowedOrigins ?? '') },
        typeOptions: verifierTypeOptions(String(body.type ?? 'slider')),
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
    return renderVerifiers(ctx, { keyId: v.keyId, keySecret, rotate: true });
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