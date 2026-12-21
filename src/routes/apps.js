import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { setFlash, takeFlash, peekFlash, clearFlash } from '../auth/sessions.js';
import { recordAudit } from '../auth/audit.js';
import {
  createClient,
  findClientByClientId,
  findClientById,
  generateClientSecret,
  hashClientSecret,
  validateClientInput,
} from '../oauth/clients.js';
import { revokeGrantsForClient } from '../oauth/tokens.js';
import { revokeConsentsForClient } from '../auth/consents.js';
import { formatDateTime } from '../util/format.js';

function loginRedirect(ctx, target = '/apps') {
  return ctx.redirect('/login?continue=' + encodeURIComponent(target), 302);
}

function requireOwnedClient(ctx, store, id) {
  const user = ctx.state.user;
  if (!user) return { redirect: loginRedirect(ctx, '/apps') };
  const client = findClientById(store, id);
  if (!client || client.ownerUserId !== user.id || client.disabled) {
    throw new HttpError(404, '应用不存在', { code: 'app_not_found' });
  }
  return { client };
}

function readForm(body) {
  return {
    name: String(body.name ?? ''),
    description: String(body.description ?? ''),
    homepageUrl: String(body.homepageUrl ?? ''),
    redirectUris: String(body.redirectUris ?? ''),
    postLogoutRedirectUris: String(body.postLogoutRedirectUris ?? ''),
    backchannelLogoutUri: String(body.backchannelLogoutUri ?? '').trim(),
    frontchannelLogoutUri: String(body.frontchannelLogoutUri ?? '').trim(),
  };
}

function formViewModel(values) {
  return {
    id: null,
    clientId: '',
    name: values.name,
    description: values.description,
    homepageUrl: values.homepageUrl,
    redirectUrisText: values.redirectUris,
    postLogoutRedirectUrisText: values.postLogoutRedirectUris,
    backchannelLogoutUri: values.backchannelLogoutUri ?? '',
    frontchannelLogoutUri: values.frontchannelLogoutUri ?? '',
  };
}

function detailViewModel(client) {
  return {
    id: client.id,
    clientId: client.clientId,
    name: client.name,
    description: client.description ?? '',
    homepageUrl: client.homepageUrl ?? '',
    redirectUris: client.redirectUris ?? [],
    postLogoutRedirectUris: client.postLogoutRedirectUris ?? [],
    backchannelLogoutUri: client.backchannelLogoutUri ?? '',
    frontchannelLogoutUri: client.frontchannelLogoutUri ?? '',
    createdAtText: formatDateTime(client.createdAt),
    updatedAtText: formatDateTime(client.updatedAt ?? client.createdAt),
  };
}

/**
 * 开发者控制台：OAuth 应用（客户端）的创建、查看、编辑、密钥重置与删除。
 */
export function registerAppsRoutes(app, deps) {
  const { config, store } = deps;

  app.get('/apps', async (ctx) => {
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/apps');
    const apps = store
      .find('clients', (client) => client.ownerUserId === user.id)
      .slice()
      .sort((a, b) => String(b.createdAt ?? '').localeCompare(String(a.createdAt ?? '')))
      .map((client) => ({
        id: client.id,
        clientId: client.clientId,
        name: client.name,
        description: client.description ?? '',
        redirectUris: client.redirectUris ?? [],
        createdAtText: formatDateTime(client.createdAt),
        detailUrl: '/apps/' + client.id,
        fromDcr: client.source === 'dcr',
      }));
    const claimNotice = ctx.query.get('claim') === 'ok' ? '已认领该动态注册应用，现在可以管理它了。' : null;
    ctx.renderPage('apps', {
      title: '我的应用',
      apps,
      notice: claimNotice,
      claimHint: '通过 RFC 7591 动态注册（/oauth2/register）创建的应用初始不属于任何账户，需用创建时返回的 client_id 与 client_secret 在此认领后才能管理。',
    });
  });

  // ---------- 认领动态注册（RFC 7591）的应用 ----------
  app.get('/apps/claim', async (ctx) => {
    if (!ctx.state.user) return loginRedirect(ctx, '/apps/claim');
    ctx.renderPage('app-claim', {
      title: '认领动态注册应用',
      clientId: '',
      error: null,
    });
  });

  app.post('/apps/claim', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/apps/claim');
    const clientId = String(body.client_id ?? '').trim();
    const clientSecret = String(body.client_secret ?? '');
    const renderClaim = (error, status = 200) => ctx.renderPage('app-claim', {
      title: '认领动态注册应用',
      clientId,
      error,
    }, { status });

    const client = clientId ? findClientByClientId(store, clientId) : null;
    // 统一错误提示，避免泄露 client_id 是否存在
    if (!client || client.disabled || client.ownerUserId) {
      recordAudit(store, { type: 'client.claim_failed', userId: user.id, ip: ctx.ip, detail: clientId.slice(0, 80) });
      return renderClaim('client_id 或 client_secret 不正确，或该应用已被认领。', 400);
    }
    const hash = hashClientSecret(clientSecret);
    if (!client.clientSecretHash || hash !== client.clientSecretHash) {
      recordAudit(store, { type: 'client.claim_failed', userId: user.id, ip: ctx.ip, detail: clientId.slice(0, 80) });
      return renderClaim('client_id 或 client_secret 不正确，或该应用已被认领。', 400);
    }
    store.update('clients', client.id, { ownerUserId: user.id, claimedAt: new Date().toISOString() });
    recordAudit(store, { type: 'client.claimed', userId: user.id, clientId: client.clientId, ip: ctx.ip });
    return ctx.redirect('/apps?claim=ok', 303);
  });

  app.get('/apps/new', async (ctx) => {
    if (!ctx.state.user) return loginRedirect(ctx, '/apps/new');
    ctx.renderPage('app-form', {
      title: '创建应用',
      app: null,
      error: null,
      isEdit: false,
      formAction: '/apps',
      cancelUrl: '/apps',
    });
  });

  app.post('/apps', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const user = ctx.state.user;
    if (!user) return loginRedirect(ctx, '/apps/new');
    const values = readForm(body);
    const result = validateClientInput(values);
    if (result.error) {
      return ctx.renderPage(
        'app-form',
        {
          title: '创建应用',
          app: formViewModel(values),
          error: result.error,
          isEdit: false,
          formAction: '/apps',
          cancelUrl: '/apps',
        },
        { status: 400 },
      );
    }
    const { client, clientSecret } = createClient(store, { ...result.values, ownerUserId: user.id, scopes: ['openid', 'email', 'profile', 'offline_access'] });
    setFlash(store, ctx.state.sessionId, { type: 'secret', clientId: client.clientId, clientSecret, message: '应用已创建。请立即保存客户端密钥。' });
    recordAudit(store, { type: 'client.created', userId: user.id, clientId: client.clientId, ip: ctx.ip, detail: client.name });
    return ctx.redirect('/apps/' + client.id, 303);
  });

  app.get('/apps/:id', async (ctx) => {
    const { client, redirect } = requireOwnedClient(ctx, store, ctx.params.id);
    if (redirect) return redirect;
    const flash = peekFlash(store, ctx.state.sessionId);
    let secret = null;
    let notice = null;
    if (flash && flash.clientId === client.clientId && flash.clientSecret) {
      secret = flash.clientSecret;
      notice = flash.message ?? null;
      clearFlash(store, ctx.state.sessionId);
    }
    const authorizeParams = new URLSearchParams({
      response_type: 'code',
      client_id: client.clientId,
      redirect_uri: client.redirectUris?.[0] ?? '',
      scope: 'openid email profile',
      state: 'demo-state',
    });
    ctx.renderPage('app-detail', {
      title: client.name,
      app: detailViewModel(client),
      secret,
      notice,
      error: null,
      authorizeUrl: config.issuer + '/oauth2/auth?' + authorizeParams.toString(),
      discoveryUrl: config.issuer + '/.well-known/openid-configuration',
      editUrl: '/apps/' + client.id + '/edit',
      resetAction: '/apps/' + client.id + '/secret',
      deleteAction: '/apps/' + client.id + '/delete',
    });
  });

  app.get('/apps/:id/edit', async (ctx) => {
    const { client, redirect } = requireOwnedClient(ctx, store, ctx.params.id);
    if (redirect) return redirect;
    ctx.renderPage('app-form', {
      title: '编辑应用',
      app: {
        id: client.id,
        clientId: client.clientId,
        name: client.name,
        description: client.description ?? '',
        homepageUrl: client.homepageUrl ?? '',
        redirectUrisText: (client.redirectUris ?? []).join('\n'),
        postLogoutRedirectUrisText: (client.postLogoutRedirectUris ?? []).join('\n'),
        backchannelLogoutUri: client.backchannelLogoutUri ?? '',
        frontchannelLogoutUri: client.frontchannelLogoutUri ?? '',
      },
      error: null,
      isEdit: true,
      formAction: '/apps/' + client.id,
      cancelUrl: '/apps/' + client.id,
    });
  });

  app.post('/apps/:id', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const { client, redirect } = requireOwnedClient(ctx, store, ctx.params.id);
    if (redirect) return redirect;
    const values = readForm(body);
    const result = validateClientInput(values);
    if (result.error) {
      return ctx.renderPage(
        'app-form',
        {
          title: '编辑应用',
          app: { ...formViewModel(values), id: client.id, clientId: client.clientId },
          error: result.error,
          isEdit: true,
          formAction: '/apps/' + client.id,
          cancelUrl: '/apps/' + client.id,
        },
        { status: 400 },
      );
    }
    store.update('clients', client.id, result.values);
    recordAudit(store, { type: 'client.updated', userId: ctx.state.user.id, clientId: client.clientId, ip: ctx.ip, detail: result.values.name });
    return ctx.redirect('/apps/' + client.id, 303);
  });

  app.post('/apps/:id/secret', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const { client, redirect } = requireOwnedClient(ctx, store, ctx.params.id);
    if (redirect) return redirect;
    if (client.isPublic) throw new HttpError(400, '公共客户端没有客户端密钥', { code: 'public_client' });
    const newSecret = generateClientSecret();
    store.update('clients', client.id, { clientSecretHash: hashClientSecret(newSecret), secretIssuedAt: new Date().toISOString() });
    setFlash(store, ctx.state.sessionId, { type: 'secret', clientId: client.clientId, clientSecret: newSecret, message: '客户端密钥已重置，旧密钥已失效。' });
    recordAudit(store, { type: 'client.secret_reset', userId: ctx.state.user.id, clientId: client.clientId, ip: ctx.ip });
    return ctx.redirect('/apps/' + client.id, 303);
  });

  app.post('/apps/:id/delete', async (ctx) => {
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const { client, redirect } = requireOwnedClient(ctx, store, ctx.params.id);
    if (redirect) return redirect;
    revokeGrantsForClient(store, client.clientId, 'client_deleted');
    revokeConsentsForClient(store, client.clientId);
    store.removeWhere('authCodes', (item) => item.clientId === client.clientId);
    store.removeWhere('authRequests', (item) => item.clientId === client.clientId);
    store.remove('clients', client.id);
    recordAudit(store, { type: 'client.deleted', userId: ctx.state.user.id, clientId: client.clientId, ip: ctx.ip, detail: client.name });
    return ctx.redirect('/apps', 303);
  });
}