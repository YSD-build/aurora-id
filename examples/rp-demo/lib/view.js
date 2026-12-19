/**
 * 页面视图模型：把会话与配置整理成模板直接可用的数据。
 * 自研模板引擎只支持路径访问与简单块语法（不支持函数调用/表达式），
 * 因此所有格式化、判断和状态文案都在这里完成。
 */
import { describeTime, formatDuration, formatIsoUtc, formatUtc, prettyJson } from './format.js';

/** 落地页上的流程说明（授权码 + PKCE + ID Token 验签）。 */
export const FLOW_STEPS = [
  {
    step: '01',
    title: '生成授权请求',
    text: '访问 /login 时，RP 生成一次性的 state、nonce 与 PKCE 的 code_verifier，并把 S256 派生出的 code_challenge 放进授权请求；state 同时写入浏览器 cookie，供回调时核对。',
  },
  {
    step: '02',
    title: '跳转 Aurora ID 授权',
    text: '浏览器被 302 跳转到 Aurora ID 的授权端点。用户在 Aurora ID 完成登录并同意授权后，认证服务器带着授权码 code 与 state 跳回 /callback。',
  },
  {
    step: '03',
    title: '服务端换取令牌',
    text: 'RP 在服务端校验 state 后，用 HTTP Basic（client_id:client_secret）认证，把 code、code_verifier 与 redirect_uri 发到令牌端点，换取 access_token、id_token 与可选的 refresh_token。',
  },
  {
    step: '04',
    title: '验证 ID Token',
    text: '从发现文档找到 jwks_uri，用 header.kid 选中 RSA 公钥并校验 RS256 签名，再逐项检查 iss、aud、exp 与本次登录的 nonce。任何一项失败都不会建立会话。',
  },
  {
    step: '05',
    title: 'userinfo 与会话',
    text: '用 access_token 调用 userinfo 获取最新资料，与 ID Token 声明合并后建立 RP 自己的内存会话（HttpOnly cookie）。退出登录时清除本地会话，并跳转 Aurora ID 完成单点登出。',
  },
];

/** ID Token 常见声明的中文说明。 */
const CLAIM_HINTS = {
  iss: '签发者：必须与配置的 issuer 完全一致',
  aud: '受众：必须等于（或包含）client_id',
  sub: '用户在 Aurora ID 的唯一标识',
  iat: '令牌签发时间',
  exp: '令牌过期时间',
  auth_time: '用户完成认证的时间',
  nonce: '与授权请求中的 nonce 一致，用于防止重放',
  email: '邮箱',
  email_verified: '邮箱是否已验证',
  name: '显示名称',
  picture: '头像地址',
  azp: '授权方：多受众令牌中标识发起授权的客户端',
};

/** ID Token 声明表格的展示顺序。 */
const CLAIM_ORDER = ['iss', 'aud', 'sub', 'iat', 'exp', 'auth_time', 'nonce', 'email', 'email_verified', 'name', 'picture'];

/** 已知声明集合：其余声明会追加到表格末尾。 */
const KNOWN_CLAIMS = new Set([...CLAIM_ORDER, 'updated_at']);

/** 落地页视图数据（issuer / clientId 由 server.js 的 ctx.locals 提供）。 */
export function buildHomeView(config) {
  return {
    title: 'Aurora 示例应用',
    documentTitle: 'Aurora 示例应用 · Aurora ID 演示依赖方',
    flowSteps: FLOW_STEPS,
    redirectUri: config.redirectUri,
    scope: config.scope,
  };
}

/** 把一个声明的值转成可读文本；时间类声明（iat/exp/auth_time/updated_at）转为 UTC 可读时间。 */
function describeClaim(key, value, nowSec) {
  if (value === undefined || value === null || value === '') return '（未提供）';
  if (typeof value === 'boolean') return value ? '是' : '否';
  if (key === 'iat' || key === 'exp' || key === 'auth_time' || key === 'updated_at') {
    return typeof value === 'number' ? describeTime(value, nowSec) : String(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => (typeof item === 'string' ? item : JSON.stringify(item))).join(', ');
  }
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/** 构造 ID Token 声明表格行：先按固定顺序展示已知声明，再追加其他声明。 */
function buildClaimRows(claims, nowSec) {
  const rows = [];
  const seen = new Set();
  for (const key of CLAIM_ORDER) {
    if (claims[key] === undefined) continue;
    rows.push({ name: key, value: describeClaim(key, claims[key], nowSec), hint: CLAIM_HINTS[key] ?? '' });
    seen.add(key);
  }
  for (const [key, value] of Object.entries(claims)) {
    if (seen.has(key) || KNOWN_CLAIMS.has(key)) continue;
    rows.push({ name: key, value: describeClaim(key, value, nowSec), hint: '' });
  }
  return rows;
}

/** 某个资料字段的来源（userinfo / ID Token / 两者）。 */
function sourceLabel(key, session) {
  const claims = session.idTokenClaims ?? {};
  const info = session.userinfo && session.userinfo.ok ? session.userinfo.data : null;
  const inUserinfo = Boolean(info && info[key] !== undefined && info[key] !== null && info[key] !== '');
  const inIdToken = claims[key] !== undefined && claims[key] !== null && claims[key] !== '';
  if (key === 'sub') return inUserinfo ? 'userinfo + ID Token（已核对一致）' : 'ID Token';
  if (inUserinfo && inIdToken) return 'userinfo + ID Token（以 userinfo 为准）';
  if (inUserinfo) return 'userinfo';
  if (inIdToken) return 'ID Token';
  return '未提供';
}

/** 构造资料页视图数据。nowMs 可注入以便测试。 */
export function buildProfileView(session, config, nowMs = Date.now()) {
  const nowSec = Math.floor(nowMs / 1000);
  const claims = session.idTokenClaims ?? {};
  const user = session.user ?? {};
  const diagnostics = session.diagnostics ?? {};
  const userinfo = session.userinfo ?? {};
  const userinfoOk = Boolean(userinfo.ok);
  const userinfoReason = userinfo.reason ? String(userinfo.reason) : '未知原因';
  const audText = Array.isArray(claims.aud) ? claims.aud.join(', ') : String(claims.aud ?? '—');

  // ---------- 登录身份 ----------
  const identityRows = [
    {
      label: '姓名（name）',
      value: user.name !== undefined && user.name !== '' ? String(user.name) : '（未提供）',
      source: sourceLabel('name', session),
    },
    {
      label: '邮箱（email）',
      value: user.email !== undefined && user.email !== '' ? String(user.email) : '（未提供）',
      source: sourceLabel('email', session),
    },
    {
      label: '邮箱已验证（email_verified）',
      value: user.email_verified === true ? '是' : user.email_verified === false ? '否' : '（未提供）',
      source: sourceLabel('email_verified', session),
    },
    {
      label: '用户标识（sub）',
      value: user.sub ? String(user.sub) : '（未提供）',
      source: sourceLabel('sub', session),
    },
  ];
  if (user.updated_at !== undefined && user.updated_at !== null) {
    identityRows.push({
      label: '资料更新时间（updated_at）',
      value: typeof user.updated_at === 'number' ? describeTime(user.updated_at, nowSec) : String(user.updated_at),
      source: sourceLabel('updated_at', session),
    });
  }
  if (user.picture) {
    identityRows.push({ label: '头像地址（picture）', value: String(user.picture), source: sourceLabel('picture', session) });
  }

  // ---------- 验证结果清单 ----------
  const verifierLength = diagnostics.pkce && diagnostics.pkce.codeVerifierLength ? diagnostics.pkce.codeVerifierLength : '?';
  const idTokenDiag = diagnostics.idToken ?? {};
  const checks = [
    {
      label: 'state 校验',
      status: 'passed',
      statusText: '通过',
      detail: '回调 state 与浏览器 rp_tx cookie 一致；pending 登录事务存在、未过期，并已一次性消费。',
    },
    {
      label: 'PKCE 校验（S256）',
      status: 'passed',
      statusText: '通过',
      detail: '授权请求携带 code_challenge（code_challenge_method=S256）；令牌请求携带 ' + verifierLength + ' 字符的 code_verifier，令牌端点接受并签发了令牌，说明 PKCE 校验通过。',
    },
    {
      label: 'ID Token RS256 验签',
      status: 'passed',
      statusText: '通过',
      detail: '使用 JWKS 公钥（kid=' + String(idTokenDiag.kid || '—') + '，alg=' + String(idTokenDiag.alg || 'RS256') + '）验签成功，签名与令牌内容匹配。',
    },
    {
      label: 'iss 校验',
      status: 'passed',
      statusText: '通过',
      detail: 'iss = ' + String(claims.iss ?? '—') + '，与 RP 配置的 issuer 完全一致。',
    },
    {
      label: 'aud 校验',
      status: 'passed',
      statusText: '通过',
      detail: 'aud = ' + audText + '，包含 client_id（' + config.clientId + '）。',
    },
    {
      label: 'exp 校验',
      status: 'passed',
      statusText: '通过',
      detail: 'exp = ' + formatUtc(claims.exp) + '；建立会话时令牌尚未过期（严格要求 exp > 当前时间）。',
    },
    {
      label: 'nonce 校验',
      status: 'passed',
      statusText: '通过',
      detail: 'ID Token 中的 nonce 与本次授权请求生成的 nonce 一致，可防止重放。',
    },
    {
      label: 'userinfo 获取',
      status: userinfoOk ? 'passed' : 'warning',
      statusText: userinfoOk ? '通过' : '已降级',
      detail: userinfoOk
        ? 'HTTP ' + String(userinfo.status ?? '—') + '，userinfo.sub 与 ID Token 的 sub 一致，资料已与 ID Token 声明合并展示。'
        : '获取失败：' + userinfoReason + '。已降级为仅使用 ID Token 声明展示用户资料。',
    },
  ];

  // ---------- 最近一次令牌交换诊断 ----------
  const tokenDiag = diagnostics.tokenEndpoint ?? {};
  const expiresInText = tokenDiag.expiresIn === null || tokenDiag.expiresIn === undefined ? '—' : tokenDiag.expiresIn + ' 秒';
  const diagnosticsRows = [
    { label: '令牌交换时间', value: formatIsoUtc(diagnostics.at) },
    { label: '令牌端点', value: String(tokenDiag.url ?? '—') },
    { label: '令牌端点响应', value: 'HTTP ' + String(tokenDiag.status ?? '—') + '（耗时 ' + formatDuration(tokenDiag.elapsedMs) + '）' },
    { label: 'token_type / expires_in', value: String(tokenDiag.tokenType ?? '—') + ' / ' + expiresInText },
    { label: 'refresh_token', value: tokenDiag.hasRefreshToken ? '已颁发（offline_access 生效）' : '未颁发' },
    { label: '授权码使用', value: '1 次（授权码一次性使用；失败不重试同一个 code）' },
    { label: 'ID Token 签名', value: 'alg=' + String(idTokenDiag.alg ?? '—') + '，kid=' + String(idTokenDiag.kid || '—') },
    {
      label: 'userinfo',
      value: userinfoOk
        ? 'HTTP ' + String(userinfo.status ?? '—') + '，成功并与 ID Token 合并'
        : '失败，已降级（' + userinfoReason + '）',
    },
    { label: '回调总耗时', value: formatDuration(diagnostics.totalMs) },
  ];
  if (diagnostics.refresh) {
    const refresh = diagnostics.refresh;
    diagnosticsRows.push({
      label: '最近一次刷新令牌',
      value: formatIsoUtc(refresh.at) + '，HTTP ' + String(refresh.status ?? '—') + '（耗时 ' + formatDuration(refresh.elapsedMs) + '）'
        + (refresh.newIdToken ? '，返回新 id_token' : '，未返回新 id_token')
        + (refresh.newRefreshToken ? '，refresh_token 已轮换' : '，refresh_token 未轮换'),
    });
  }

  // ---------- access_token 摘要（不展示令牌原文） ----------
  const tokenLength = typeof session.accessToken === 'string' ? session.accessToken.length : 0;
  const accessTokenInfo = {
    tokenType: String(session.tokenType || 'Bearer'),
    scope: String(session.scope || '（未返回）'),
    expiresIn: session.expiresIn === null || session.expiresIn === undefined ? '（未返回）' : session.expiresIn + ' 秒',
    refreshText: session.refreshToken ? '已颁发，可用于 POST /refresh 刷新令牌' : '未颁发（授权请求包含 offline_access 且用户同意时才会颁发）',
    formText: session.accessTokenJwt ? 'JWT（下方仅展示解码后的 header / payload，不展示令牌原文）' : '不透明令牌（仅展示元数据，不展示令牌原文）',
    lengthText: tokenLength + ' 字符',
    isJwt: Boolean(session.accessTokenJwt),
    headerText: session.accessTokenJwt ? prettyJson(session.accessTokenJwt.header) : '',
    payloadText: session.accessTokenJwt ? prettyJson(session.accessTokenJwt.payload) : '',
  };

  const sessionInfo = {
    createdAtText: formatUtc(Math.floor(session.createdAt / 1000)),
    expiresAtText: formatUtc(Math.floor(session.expiresAt / 1000)),
  };

  return {
    title: '用户资料',
    documentTitle: '用户资料 · Aurora 示例应用',
    displayName: user.name || user.email || '（未提供姓名）',
    displayEmail: user.email || '（未提供邮箱）',
    emailVerified: user.email_verified === true,
    userinfoFailed: !userinfoOk,
    userinfoReason,
    identityRows,
    checks,
    diagnosticsRows,
    diagnosticsAtText: diagnostics.at ? '令牌交换于 ' + formatIsoUtc(diagnostics.at) : '',
    claimRows: buildClaimRows(claims, nowSec),
    accessTokenInfo,
    idToken: session.idToken,
    hasRefreshToken: Boolean(session.refreshToken),
    sessionInfo,
  };
}
