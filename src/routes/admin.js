import { HttpError } from '../framework/errors.js';
import { verifyCsrf } from '../auth/csrf.js';
import { isAdmin, findUserByEmail } from '../auth/users.js';
import { AUDIT_LABELS, listAudits, recordAudit } from '../auth/audit.js';
import { destroyUserSessions, sanitizeContinue } from '../auth/sessions.js';
import { formatDateTime } from '../util/format.js';
import { getSettings, updateSettings } from '../auth/settings.js';
import { SYSTEM_VERIFIER_KEY_ID } from '../captcha/verifiers.js';

function loginRedirect(ctx, target = '/admin') {
  return ctx.redirect('/login?continue=' + encodeURIComponent(target), 302);
}

/**
 * 管理后台（需要管理员角色）：
 *  - /admin            概览
 *  - /admin/users      用户列表与操作（禁用 / 启用 / 角色 / 强制下线）
 *  - /admin/clients    全部 OAuth 客户端（含动态注册未归属、禁用）
 *  - /admin/audit      审计检索
 */
export function registerAdminRoutes(app, deps) {
  const { config, store } = deps;

  const requireAdmin = (ctx) => {
    const user = ctx.state.user;
    if (!user) return { redirect: loginRedirect(ctx) };
    if (!isAdmin(user)) throw new HttpError(403, '需要管理员权限才能访问管理后台', { code: 'forbidden' });
    return { user };
  };

  const lastLoginMap = () => {
    const map = new Map();
    for (const log of store.find('auditLogs', (item) => item.type === 'user.login' && item.userId)) {
      const at = Date.parse(log.at ?? log.createdAt);
      if (Number.isNaN(at)) continue;
      if (!map.has(log.userId) || at > map.get(log.userId)) map.set(log.userId, at);
    }
    return map;
  };

  // ---------- 主题切换（经典 OA / 炫彩），写入 Cookie 并返回原页面 ----------
  app.post('/admin/theme', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const theme = body.theme === 'vivid' ? 'vivid' : 'classic';
    ctx.cookies.set('aurora_admin_theme', theme, {
      maxAge: 365 * 24 * 3600,
      httpOnly: true,
      sameSite: 'Lax',
      secure: config.cookieSecure,
      path: '/admin',
    });
    return ctx.redirect(sanitizeContinue(body.next, '/admin'), 303);
  });

  app.get('/admin', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const users = store.collection('users');
    const clients = store.collection('clients');
    const sessions = store.collection('sessions');
    const now = Date.now();
    const weekAgo = now - 7 * 24 * 3600 * 1000;
    const lastLogin = lastLoginMap();
    const logins7d = store.find('auditLogs', (item) => item.type === 'user.login' && Date.parse(item.at ?? item.createdAt) >= weekAgo).length;
    const failed7d = store.find('auditLogs', (item) => item.type === 'user.login_failed' && Date.parse(item.at ?? item.createdAt) >= weekAgo).length;
    const mfaUsers = users.filter((u) => u.mfa?.enabled).length;
    const dcrClients = clients.filter((c) => c.source === 'dcr');
    const recentAdmin = store
      .find('auditLogs', (item) => String(item.type).startsWith('admin.'))
      .sort((a, b) => Date.parse(b.at ?? b.createdAt) - Date.parse(a.at ?? a.createdAt))
      .slice(0, 8)
      .map((item) => ({
        typeLabel: AUDIT_LABELS[item.type] ?? item.type,
        atText: formatDateTime(item.at ?? item.createdAt),
        detail: item.detail ?? '',
        ip: item.ip ?? '',
      }));
    const recentFailed = store
      .find('auditLogs', (item) => item.type === 'user.login_failed')
      .sort((a, b) => Date.parse(b.at ?? b.createdAt) - Date.parse(a.at ?? a.createdAt))
      .slice(0, 6)
      .map((item) => ({
        atText: formatDateTime(item.at ?? item.createdAt),
        detail: item.detail ?? '',
        ip: item.ip ?? '',
      }));
    const userEmails = new Map(users.map((u) => [u.id, u.email]));
    const recentLogins = store
      .find('auditLogs', (item) => item.type === 'user.login')
      .sort((a, b) => Date.parse(b.at ?? b.createdAt) - Date.parse(a.at ?? a.createdAt))
      .slice(0, 6)
      .map((item) => ({
        atText: formatDateTime(item.at ?? item.createdAt),
        email: userEmails.get(item.userId) ?? '—',
        ip: item.ip ?? '',
      }));
    ctx.renderPage('admin-overview', {
      title: '系统概览',
      statUsers: users.length,
      statUsersEnabled: users.filter((u) => !u.disabled).length,
      statUsersDisabled: users.filter((u) => u.disabled).length,
      statClients: clients.length,
      statSessions: sessions.filter((s) => Date.parse(s.expiresAt) > now).length,
      statMfaUsers: mfaUsers,
      statLogins7d: logins7d,
      statFailed7d: failed7d,
      recentAdmin,
      hasRecentAdmin: recentAdmin.length > 0,
      recentFailed,
      hasRecentFailed: recentFailed.length > 0,
      recentLogins,
      hasRecentLogins: recentLogins.length > 0,
      unclaimedDcr: dcrClients.filter((c) => !c.ownerUserId).length,
      lastLoginCount: lastLogin.size,
    }, { layout: 'layout-admin' });
  });

  // ---------- 用户 ----------
  app.get('/admin/users', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const query = String(ctx.query.get('q') ?? '').trim().toLowerCase();
    const page = Math.max(1, Number(ctx.query.get('page')) || 1);
    const pageSize = 20;
    const sessions = store.collection('sessions');
    const sessionCount = new Map();
    for (const s of sessions) sessionCount.set(s.userId, (sessionCount.get(s.userId) ?? 0) + 1);
    const lastLogin = lastLoginMap();
    let rows = store.collection('users').slice().sort((a, b) => String(b.createdAt ?? '').localeCompare(String(a.createdAt ?? '')));
    if (query) rows = rows.filter((u) => String(u.email).toLowerCase().includes(query) || String(u.name).toLowerCase().includes(query));
    const total = rows.length;
    const pageCount = Math.max(1, Math.ceil(total / pageSize));
    const current = Math.min(page, pageCount);
    const items = rows.slice((current - 1) * pageSize, current * pageSize).map((u) => ({
      id: u.id,
      email: u.email,
      name: u.name,
      isAdmin: u.role === 'admin',
      disabled: Boolean(u.disabled),
      mfaEnabled: Boolean(u.mfa?.enabled),
      emailVerified: Boolean(u.emailVerified),
      sessions: sessionCount.get(u.id) ?? 0,
      createdAtText: formatDateTime(u.createdAt),
      lastLoginText: lastLogin.has(u.id) ? formatDateTime(lastLogin.get(u.id)) : '从未',
      isSelf: u.id === guard.user.id,
      detailUrl: '/admin/users/' + u.id,
      disableAction: '/admin/users/' + u.id + '/disable',
      enableAction: '/admin/users/' + u.id + '/enable',
      logoutAction: '/admin/users/' + u.id + '/logout',
      roleAction: '/admin/users/' + u.id + '/role',
    }));
    ctx.renderPage('admin-users', {
      title: '用户管理',
      items,
      total,
      query,
      page: current,
      pageCount,
      hasPrev: current > 1,
      hasNext: current < pageCount,
      prevUrl: '/admin/users?page=' + (current - 1) + (query ? '&q=' + encodeURIComponent(query) : ''),
      nextUrl: '/admin/users?page=' + (current + 1) + (query ? '&q=' + encodeURIComponent(query) : ''),
    }, { layout: 'layout-admin' });
  });

  app.get('/admin/users/:id', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const u = store.get('users', ctx.params.id);
    if (!u) throw new HttpError(404, '用户不存在', { code: 'not_found' });
    const audits = listAudits(store, { userId: u.id, limit: 20 }).map((item) => ({
      typeLabel: AUDIT_LABELS[item.type] ?? item.type,
      atText: formatDateTime(item.at ?? item.createdAt),
      detail: item.detail ?? '',
      clientId: item.clientId ?? '',
      ip: item.ip ?? '',
    }));
    const sessions = store.find('sessions', (s) => s.userId === u.id).map((s) => ({
      id: s.id.slice(0, 8) + '…',
      createdAtText: formatDateTime(s.createdAt),
      expiresAtText: formatDateTime(s.expiresAt),
      amr: (s.amr ?? []).join(' + ') || 'pwd',
      ip: s.ip ?? '',
    }));
    const clients = store.find('clients', (c) => c.ownerUserId === u.id).map((c) => ({ id: c.id, name: c.name, clientId: c.clientId }));
    ctx.renderPage('admin-user', {
      title: '用户详情',
      target: {
        id: u.id,
        email: u.email,
        name: u.name,
        isAdmin: u.role === 'admin',
        disabled: Boolean(u.disabled),
        mfaEnabled: Boolean(u.mfa?.enabled),
        emailVerified: Boolean(u.emailVerified),
        createdAtText: formatDateTime(u.createdAt),
      },
      isSelf: u.id === guard.user.id,
      audits,
      hasAudits: audits.length > 0,
      sessions,
      hasSessions: sessions.length > 0,
      clients,
      hasClients: clients.length > 0,
      disableAction: '/admin/users/' + u.id + '/disable',
      enableAction: '/admin/users/' + u.id + '/enable',
      logoutAction: '/admin/users/' + u.id + '/logout',
      roleAction: '/admin/users/' + u.id + '/role',
      backUrl: '/admin/users',
    }, { layout: 'layout-admin' });
  });

  const loadTarget = (ctx) => {
    const u = store.get('users', ctx.params.id);
    if (!u) throw new HttpError(404, '用户不存在', { code: 'not_found' });
    return u;
  };
  const afterAction = (ctx) => ctx.redirect('/admin/users', 303);

  app.post('/admin/users/:id/disable', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const target = loadTarget(ctx);
    if (target.id === guard.user.id) throw new HttpError(400, '不能禁用你自己的账户', { code: 'bad_request' });
    store.update('users', target.id, { disabled: true });
    destroyUserSessions(store, target.id);
    recordAudit(store, { type: 'admin.user_disabled', userId: guard.user.id, ip: ctx.ip, detail: target.email });
    return afterAction(ctx);
  });

  app.post('/admin/users/:id/enable', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const target = loadTarget(ctx);
    store.update('users', target.id, { disabled: false });
    recordAudit(store, { type: 'admin.user_enabled', userId: guard.user.id, ip: ctx.ip, detail: target.email });
    return afterAction(ctx);
  });

  app.post('/admin/users/:id/logout', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const target = loadTarget(ctx);
    const count = destroyUserSessions(store, target.id);
    recordAudit(store, { type: 'admin.user_forced_logout', userId: guard.user.id, ip: ctx.ip, detail: target.email + ' · ' + count + ' 个会话' });
    return afterAction(ctx);
  });

  app.post('/admin/users/:id/role', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const target = loadTarget(ctx);
    if (target.id === guard.user.id) throw new HttpError(400, '不能修改你自己的角色（避免误锁管理后台）', { code: 'bad_request' });
    const nextRole = target.role === 'admin' ? 'user' : 'admin';
    store.update('users', target.id, { role: nextRole });
    recordAudit(store, { type: nextRole === 'admin' ? 'admin.granted' : 'admin.revoked', userId: guard.user.id, ip: ctx.ip, detail: target.email });
    return afterAction(ctx);
  });

  // ---------- 客户端 ----------
  app.get('/admin/clients', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const page = Math.max(1, Number(ctx.query.get('page')) || 1);
    const pageSize = 20;
    const users = new Map(store.collection('users').map((u) => [u.id, u]));
    const rows = store.collection('clients').slice().sort((a, b) => String(b.createdAt ?? '').localeCompare(String(a.createdAt ?? '')));
    const total = rows.length;
    const pageCount = Math.max(1, Math.ceil(total / pageSize));
    const current = Math.min(page, pageCount);
    const items = rows.slice((current - 1) * pageSize, current * pageSize).map((c) => {
      const owner = c.ownerUserId ? users.get(c.ownerUserId) : null;
      return {
        id: c.id,
        clientId: c.clientId,
        name: c.name,
        ownerText: owner ? owner.email : (c.source === 'dcr' ? '未认领（动态注册）' : '无归属'),
        isDcr: c.source === 'dcr',
        disabled: Boolean(c.disabled),
        isPublic: Boolean(c.isPublic),
        redirectCount: (c.redirectUris ?? []).length,
        createdAtText: formatDateTime(c.createdAt),
        registeredIp: c.registeredIp ?? '',
        disableAction: '/admin/clients/' + c.id + '/disable',
        enableAction: '/admin/clients/' + c.id + '/enable',
      };
    });
    ctx.renderPage('admin-clients', {
      title: '客户端管理',
      items,
      total,
      page: current,
      pageCount,
      hasPrev: current > 1,
      hasNext: current < pageCount,
      prevUrl: '/admin/clients?page=' + (current - 1),
      nextUrl: '/admin/clients?page=' + (current + 1),
    }, { layout: 'layout-admin' });
  });

  app.post('/admin/clients/:id/disable', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const client = store.get('clients', ctx.params.id);
    if (!client) throw new HttpError(404, '客户端不存在', { code: 'not_found' });
    store.update('clients', client.id, { disabled: true });
    recordAudit(store, { type: 'admin.client_disabled', userId: guard.user.id, clientId: client.clientId, ip: ctx.ip });
    return ctx.redirect('/admin/clients', 303);
  });

  app.post('/admin/clients/:id/enable', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const client = store.get('clients', ctx.params.id);
    if (!client) throw new HttpError(404, '客户端不存在', { code: 'not_found' });
    store.update('clients', client.id, { disabled: false });
    recordAudit(store, { type: 'admin.client_enabled', userId: guard.user.id, clientId: client.clientId, ip: ctx.ip });
    return ctx.redirect('/admin/clients', 303);
  });

  // ---------- 审计 ----------
  // 管理员全量审计导出（CSV，按当前筛选）
  app.get('/admin/audit/export', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const filters = {
      userId: String(ctx.query.get('user_id') ?? '').trim(),
      clientId: String(ctx.query.get('client_id') ?? '').trim(),
      type: String(ctx.query.get('type') ?? '').trim(),
      email: String(ctx.query.get('email') ?? '').trim(),
    };
    let rows = store.collection('auditLogs').slice().sort((a, b) => Date.parse(b.at ?? b.createdAt) - Date.parse(a.at ?? a.createdAt));
    if (filters.userId) rows = rows.filter((item) => item.userId === filters.userId);
    if (filters.clientId) rows = rows.filter((item) => item.clientId === filters.clientId);
    if (filters.type) rows = rows.filter((item) => item.type === filters.type);
    if (filters.email) {
      const user = findUserByEmail(store, filters.email);
      rows = rows.filter((item) => (user ? item.userId === user.id : false));
    }
    const users = new Map(store.collection('users').map((u) => [u.id, u]));
    const cell = (value) => {
      const text = String(value ?? '');
      if (/[",\r\n]/.test(text)) return '"' + text.replaceAll('"', '""') + '"';
      return text;
    };
    const header = 'time,type,userId,userEmail,clientId,ip,detail';
    const lines = rows.map((item) => [
      item.at ?? item.createdAt,
      item.type,
      item.userId ?? '',
      item.userId ? (users.get(item.userId)?.email ?? '') : '',
      item.clientId ?? '',
      item.ip ?? '',
      item.detail ?? '',
    ].map(cell).join(','));
    const csv = '\ufeff' + [header, ...lines].join('\r\n') + '\r\n';
    recordAudit(store, { type: 'admin.audit_exported', userId: ctx.state.user.id, ip: ctx.ip, detail: 'rows=' + rows.length });
    ctx.set('Content-Type', 'text/csv; charset=utf-8');
    ctx.set('Content-Disposition', 'attachment; filename="aurora-admin-audit.csv"');
    return ctx.text(csv, 200);
  });

  // ---------- 系统设置 ----------
  app.get('/admin/settings', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const settings = getSettings(store);
    const captchaMode = settings.loginCaptchaMode ?? config.loginCaptchaMode ?? 'always';
    const modeLabels = { always: '始终要求', after_failures: '连续失败后要求', off: '关闭' };
    const systemVerifier = store.findOne('captchaVerifiers', (item) => item.keyId === SYSTEM_VERIFIER_KEY_ID);
    ctx.renderPage('admin-settings', {
      title: '系统设置',
      requireMfa: settings.requireMfa,
      adminEmails: (config.adminEmails ?? []).join(', '),
      loginCaptchaAfter: config.loginCaptchaAfter ?? 3,
      loginCaptchaMode: captchaMode,
      loginCaptchaModeLabel: modeLabels[captchaMode] ?? captchaMode,
      loginCaptchaModeAlways: captchaMode === 'always',
      loginCaptchaModeAfter: captchaMode === 'after_failures',
      loginCaptchaModeOff: captchaMode === 'off',
      captchaModeFromConfig: settings.loginCaptchaMode === null,
      systemVerifierType: settings.systemVerifierType ?? 'slider',
      systemVerifierTypeLabel: ({ slider: '滑块拼图', click: '文字点选', rotate: '旋转验证', math: '算术验证', icon: '图标点选' })[settings.systemVerifierType ?? 'slider'] ?? '滑块拼图',
      typeOptions: ['slider', 'click', 'rotate', 'math', 'icon'].map((value) => ({
        value,
        label: ({ slider: '滑块拼图', click: '文字点选', rotate: '旋转验证', math: '算术验证', icon: '图标点选' })[value],
        selected: value === (settings.systemVerifierType ?? 'slider'),
      })),
      systemVerifierDifficulty: settings.systemVerifierDifficulty ?? 2,
      difficultyOptions: [1, 2, 3, 4, 5].map((value) => ({ value, selected: value === (settings.systemVerifierDifficulty ?? 2) })),
      systemVerifierCreated: Boolean(systemVerifier),
      sessionBindUa: config.sessionBindUserAgent === false ? '已关闭' : '已开启',
      storage: config.storage ?? 'json',
      mailerMode: config.smtp?.host ? 'SMTP（' + config.smtp.host + '）' : 'console 日志',
      saved: ctx.query.get('saved') === '1',
    }, { layout: 'layout-admin' });
  });

  app.post('/admin/settings', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const body = await ctx.body();
    verifyCsrf(ctx, body._csrf);
    const section = String(body.section ?? 'mfa');
    let detail;
    if (section === 'captcha') {
      const settings = updateSettings(store, {
        loginCaptchaMode: String(body.loginCaptchaMode ?? 'always'),
        systemVerifierType: String(body.systemVerifierType ?? 'slider'),
        systemVerifierDifficulty: Number(body.systemVerifierDifficulty ?? 2),
      });
      // 同步已经创建的系统验证器记录，立即生效
      const verifier = store.findOne('captchaVerifiers', (item) => item.keyId === SYSTEM_VERIFIER_KEY_ID);
      if (verifier) {
        store.update('captchaVerifiers', verifier.id, {
          settings: { ...verifier.settings, type: settings.systemVerifierType ?? 'slider', difficulty: settings.systemVerifierDifficulty ?? 2 },
        });
      }
      detail = 'loginCaptchaMode=' + (settings.loginCaptchaMode ?? 'config') + ',type=' + (settings.systemVerifierType ?? 'slider') + ',difficulty=' + (settings.systemVerifierDifficulty ?? 2);
    } else {
      const requireMfa = body.requireMfa === '1' || body.requireMfa === 'on' || body.requireMfa === 'true';
      updateSettings(store, { requireMfa });
      detail = 'requireMfa=' + requireMfa;
    }
    recordAudit(store, { type: 'admin.settings_updated', userId: ctx.state.user.id, ip: ctx.ip, detail });
    return ctx.redirect('/admin/settings?saved=1', 303);
  });

  app.get('/admin/audit', async (ctx) => {
    const guard = requireAdmin(ctx);
    if (guard.redirect) return guard.redirect;
    const filters = {
      userId: String(ctx.query.get('user_id') ?? '').trim(),
      clientId: String(ctx.query.get('client_id') ?? '').trim(),
      type: String(ctx.query.get('type') ?? '').trim(),
      email: String(ctx.query.get('email') ?? '').trim(),
    };
    const page = Math.max(1, Number(ctx.query.get('page')) || 1);
    const pageSize = 30;
    let rows = store.collection('auditLogs').slice().sort((a, b) => Date.parse(b.at ?? b.createdAt) - Date.parse(a.at ?? a.createdAt));
    if (filters.userId) rows = rows.filter((item) => item.userId === filters.userId);
    if (filters.clientId) rows = rows.filter((item) => item.clientId === filters.clientId);
    if (filters.type) rows = rows.filter((item) => item.type === filters.type);
    if (filters.email) {
      const user = findUserByEmail(store, filters.email);
      rows = rows.filter((item) => (user ? item.userId === user.id : false));
    }
    const total = rows.length;
    const pageCount = Math.max(1, Math.ceil(total / pageSize));
    const current = Math.min(page, pageCount);
    const users = new Map(store.collection('users').map((u) => [u.id, u]));
    const items = rows.slice((current - 1) * pageSize, current * pageSize).map((item) => ({
      atText: formatDateTime(item.at ?? item.createdAt),
      type: item.type,
      typeLabel: AUDIT_LABELS[item.type] ?? item.type,
      userText: item.userId ? (users.get(item.userId)?.email ?? item.userId.slice(0, 8)) : '—',
      clientId: item.clientId ?? '',
      ip: item.ip ?? '',
      detail: item.detail ?? '',
    }));
    const typeOptions = Object.entries(AUDIT_LABELS)
      .map(([value, label]) => ({ value, label, selected: value === filters.type }))
      .sort((a, b) => a.value.localeCompare(b.value));
    const buildUrl = (nextPage) => {
      const params = new URLSearchParams();
      if (filters.userId) params.set('user_id', filters.userId);
      if (filters.clientId) params.set('client_id', filters.clientId);
      if (filters.type) params.set('type', filters.type);
      if (filters.email) params.set('email', filters.email);
      params.set('page', String(nextPage));
      return '/admin/audit?' + params.toString();
    };
    ctx.renderPage('admin-audit', {
      title: '审计日志',
      items,
      total,
      filters,
      typeOptions,
      page: current,
      pageCount,
      hasPrev: current > 1,
      hasNext: current < pageCount,
      prevUrl: buildUrl(current - 1),
      nextUrl: buildUrl(current + 1),
      exportUrl: '/admin/audit/export?' + new URLSearchParams(Object.entries(filters).filter(([, v]) => v).map(([k, v]) => [k === 'userId' ? 'user_id' : k === 'clientId' ? 'client_id' : k, v])).toString(),
    }, { layout: 'layout-admin' });
  });
}