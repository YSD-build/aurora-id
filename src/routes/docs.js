import { SCOPE_DEFINITIONS } from '../oauth/constants.js';

function loginRedirect(ctx, target) {
  return ctx.redirect('/login?continue=' + encodeURIComponent(target), 302);
}

/** 文档中的代码示例使用 {{{code}}} 输出时需要转义，这里统一由模板的 {{code}} 完成。 */
const samples = [
  {
    id: 'pkce',
    title: '1. 生成 PKCE 与一次性参数',
    desc: '授权请求发起前生成；code_verifier 必须由服务端保存，state 与 nonce 也要绑定到当前浏览器会话。',
    code: `import crypto from 'node:crypto';

const b64url = (buf) => buf.toString('base64url');

// PKCE：verifier 43~128 字符，challenge = BASE64URL(SHA256(verifier))
const codeVerifier = b64url(crypto.randomBytes(32));
const codeChallenge = b64url(
  crypto.createHash('sha256').update(codeVerifier, 'ascii').digest()
);

// 防 CSRF 的 state，以及绑定到 ID Token 的 nonce
const state = b64url(crypto.randomBytes(24));
const nonce = b64url(crypto.randomBytes(16));

// 将 state / nonce / codeVerifier 存入服务端会话（或 HttpOnly Cookie），等待回调校验`,
  },
  {
    id: 'authorize',
    title: '2. 构造授权 URL 并跳转',
    desc: '把浏览器 302 到授权端点。redirect_uri 必须与控制台登记的值完全一致（含协议、主机、端口、路径）。',
    code: `const url = new URL('https://sso.example.com/oauth2/auth');
url.searchParams.set('response_type', 'code');
url.searchParams.set('client_id', 'your-client-id');
url.searchParams.set('redirect_uri', 'https://your-app.example/callback');
url.searchParams.set('scope', 'openid email profile');
url.searchParams.set('state', state);
url.searchParams.set('nonce', nonce);
url.searchParams.set('code_challenge', codeChallenge);
url.searchParams.set('code_challenge_method', 'S256');

// 302 跳转到 url.toString()
// 未登录 → 认证中心 login 页；已登录且未同意 → 同意页；已同意 → 直接带 code 回调`,
  },
  {
    id: 'callback',
    title: '3. 回调校验（必须先做）',
    desc: '回调到达后先校验 error 与 state，再拿 code 换令牌。校验失败必须中止，不能用同一个 code 重试。',
    code: `// GET /callback?code=...&state=...
if (query.get('error')) {
  throw new Error(query.get('error_description') || query.get('error'));
}
const state = query.get('state');
const code = query.get('code');
if (!state || state !== session.savedState) {
  throw new Error('state 不匹配，疑似 CSRF 攻击');
}
// 一次性消费：删除服务端保存的 state / nonce / codeVerifier
const { nonce, codeVerifier } = consumePending(state);
if (!code) throw new Error('缺少授权码');`,
  },
  {
    id: 'token',
    title: '4. 用授权码换取令牌',
    desc: '服务端直接调用令牌端点（不要暴露 client_secret 给浏览器）。客户端认证用 HTTP Basic，凭证需先做 URL 编码。',
    code: `const body = new URLSearchParams({
  grant_type: 'authorization_code',
  code,
  redirect_uri: 'https://your-app.example/callback',
  code_verifier: codeVerifier,
});
const basic = Buffer.from(
  encodeURIComponent(clientId) + ':' + encodeURIComponent(clientSecret)
).toString('base64');

const res = await fetch('https://sso.example.com/oauth2/token', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: 'Basic ' + basic,
  },
  body,
});
const tokens = await res.json();
// { access_token, token_type:'Bearer', expires_in, scope, id_token, refresh_token? }`,
  },
  {
    id: 'idtoken',
    title: '5. 校验 ID Token（RS256 + JWKS）',
    desc: '必须使用发现文档中的 jwks_uri 取公钥，按 kid 选密钥；验签通过后再校验 iss / aud / exp / nonce。',
    code: `import crypto from 'node:crypto';

const [h, p, s] = idToken.split('.');
const header = JSON.parse(Buffer.from(h, 'base64url').toString());
const jwks = await (await fetch('https://sso.example.com/oauth2/jwks')).json();
const jwk = jwks.keys.find((k) => k.kid === header.kid);
if (!jwk) throw new Error('找不到匹配的 kid');
const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });

const ok = crypto.verify(
  'RSA-SHA256',
  Buffer.from(h + '.' + p),
  publicKey,
  Buffer.from(s, 'base64url')
);
if (!ok) throw new Error('签名校验失败');

const claims = JSON.parse(Buffer.from(p, 'base64url').toString());
if (claims.iss !== 'https://sso.example.com') throw new Error('iss 不匹配');
if (claims.aud !== clientId) throw new Error('aud 不匹配');
if (claims.exp <= Math.floor(Date.now() / 1000)) throw new Error('已过期');
if (claims.nonce !== nonce) throw new Error('nonce 不匹配');`,
  },
  {
    id: 'userinfo',
    title: '6. 调用 UserInfo 获取资料',
    desc: 'access_token 以 Bearer 方式传递；返回字段取决于授权时的 scope。userinfo 失败可降级只用 ID Token 声明。',
    code: `const res = await fetch('https://sso.example.com/oauth2/userinfo', {
  headers: { Authorization: 'Bearer ' + tokens.access_token },
});
if (!res.ok) throw new Error('userinfo HTTP ' + res.status);
const profile = await res.json();
// { sub, email?, email_verified?, name?, picture?, updated_at? }

// 建议：合并 profile 与 claims，且核对 sub 一致
if (profile.sub !== claims.sub) throw new Error('sub 不一致');
const user = { ...claims, ...profile };`,
  },
  {
    id: 'refresh',
    title: '刷新令牌（可选）',
    desc: '请求 offline_access 时才会签发 refresh_token。每次刷新都会轮换；旧令牌被重复使用会撤销整个授权家族。',
    code: `const body = new URLSearchParams({
  grant_type: 'refresh_token',
  refresh_token: savedRefreshToken,
});
const res = await fetch('https://sso.example.com/oauth2/token', {
  method: 'POST',
  headers: {
    'Content-Type': 'application/x-www-form-urlencoded',
    Authorization: 'Basic ' + basic,
  },
  body,
});
const tokens = await res.json();
// 写回新 refresh_token，旧令牌立即失效`,
  },
  {
    id: 'logout',
    title: '单点登出（RP-Initiated Logout）',
    desc: '清掉本应用会话后，带 id_token_hint 跳到认证中心 /logout，post_logout_redirect_uri 必须预先登记。',
    code: `const url = new URL('https://sso.example.com/logout');
url.searchParams.set('id_token_hint', idToken);
url.searchParams.set('post_logout_redirect_uri', 'https://your-app.example/');
url.searchParams.set('client_id', clientId);
// 302 跳转：认证中心清除会话后跳回应用首页`,
  },
];

/**
 * 开发者文档页：完整集成指南（可复制的示例、端点参数、错误码、常见坑）。
 */
export function registerDocsRoute(app, deps) {
  const { config } = deps;

  app.get('/docs', async (ctx) => {
    if (!ctx.state.user) return loginRedirect(ctx, '/docs');

    const issuer = config.issuer;
    ctx.renderPage('docs', {
      title: '开发者文档',
      issuer,
      repoUrl: config.repoUrl,
      samples,

      toc: [
        { id: 'flow', label: '接入流程' },
        { id: 'endpoints', label: '端点详解' },
        { id: 'examples', label: '代码示例' },
        { id: 'tokens', label: '令牌与声明' },
        { id: 'captcha', label: '验证码服务' },
        { id: 'errors', label: '错误码' },
        { id: 'pitfalls', label: '常见坑' },
      ],

      flowSteps: [
        { n: '1', title: '注册应用', desc: '在「我的应用」创建客户端，登记回调地址与退出后跳转地址，拿到 client_id 与 client_secret。' },
        { n: '2', title: '生成 PKCE', desc: '服务端生成 code_verifier / state / nonce，保存到当前会话。' },
        { n: '3', title: '跳转授权', desc: '浏览器 302 到 /oauth2/auth；未登录先登录，首次授权显示同意页。' },
        { n: '4', title: '接收回调', desc: '校验 state 与 error，取出一次性授权码。' },
        { n: '5', title: '换取令牌', desc: '服务端 POST /oauth2/token，用 code + code_verifier + 客户端认证换取令牌。' },
        { n: '6', title: '验证并建立会话', desc: '验签 ID Token，调用 userinfo，合并用户资料， RP 建立自己的会话。' },
      ],

      endpointGroups: [
        {
          title: '授权端点',
          method: 'GET',
          path: '/oauth2/auth',
          desc: '发起授权码流程。支持 response_type=code，仅 S256 PKCE。',
          params: [
            { name: 'response_type', required: true, desc: '固定为 code' },
            { name: 'client_id', required: true, desc: '应用的 Client ID' },
            { name: 'redirect_uri', required: true, desc: '必须与控制台登记值完全一致' },
            { name: 'scope', required: false, desc: '空格分隔；默认 openid email profile' },
            { name: 'state', required: true, desc: '一次性随机值，原样回传，防 CSRF' },
            { name: 'nonce', required: true, desc: '随机值，写入 ID Token，防重放' },
            { name: 'code_challenge', required: true, desc: 'S256(code_verifier)' },
            { name: 'code_challenge_method', required: true, desc: '固定 S256' },
            { name: 'prompt', required: false, desc: 'none / login / consent / select_account' },
            { name: 'login_hint', required: false, desc: '预填登录邮箱' },
          ],
        },
        {
          title: '令牌端点',
          method: 'POST',
          path: '/oauth2/token',
          desc: 'Content-Type 必须为 application/x-www-form-urlencoded；客户端认证支持 client_secret_basic / client_secret_post。',
          params: [
            { name: 'grant_type', required: true, desc: 'authorization_code 或 refresh_token' },
            { name: 'code', required: '授权码模式', desc: '一次性授权码，5 分钟有效' },
            { name: 'redirect_uri', required: '授权码模式', desc: '必须与授权请求一致' },
            { name: 'code_verifier', required: '授权码模式', desc: '原始 PKCE verifier' },
            { name: 'refresh_token', required: '刷新模式', desc: '有效的刷新令牌' },
            { name: 'scope', required: false, desc: '刷新时可缩小 scope，不能扩大' },
          ],
        },
        {
          title: 'UserInfo 端点',
          method: 'GET / POST',
          path: '/oauth2/userinfo',
          desc: 'Bearer Token 调用；返回字段由 access_token 的 scope 决定。',
          params: [
            { name: 'Authorization', required: true, desc: '请求头：Bearer <access_token>' },
            { name: 'access_token', required: '仅 POST', desc: '也可在表单体中传递' },
          ],
        },
        {
          title: 'JWKS 公钥',
          method: 'GET',
          path: '/oauth2/jwks',
          desc: '返回 RS256 公钥集合，用于验证 ID Token / Access Token 签名。建议缓存 5 分钟。',
          params: [],
        },
        {
          title: '令牌撤销',
          method: 'POST',
          path: '/oauth2/revoke',
          desc: 'RFC 7009。撤销 refresh_token 会撤销整个授权家族；撤销 access_token 会加入 jti 黑名单。无效令牌同样返回 200。',
          params: [
            { name: 'token', required: true, desc: '要撤销的令牌' },
            { name: 'token_type_hint', required: false, desc: 'access_token 或 refresh_token' },
          ],
        },
        {
          title: '单点登出',
          method: 'GET',
          path: '/logout',
          desc: '清除认证中心会话；带已注册 post_logout_redirect_uri 时跳回应用。',
          params: [
            { name: 'id_token_hint', required: false, desc: '原 ID Token，用于识别客户端' },
            { name: 'post_logout_redirect_uri', required: false, desc: '须在控制台登记' },
            { name: 'client_id', required: false, desc: '客户端 ID' },
            { name: 'state', required: false, desc: '原样回传' },
          ],
        },
        {
          title: '发现文档',
          method: 'GET',
          path: '/.well-known/openid-configuration',
          desc: 'Provider 元数据。生产应用建议启动时拉取并缓存端点，而不是硬编码。',
          params: [],
        },
      ],

      simpleEndpoints: [
        { method: 'GET', path: '/.well-known/openid-configuration', desc: 'OpenID Provider 发现文档' },
        { method: 'GET', path: '/oauth2/auth', desc: '授权端点（授权码 + PKCE）' },
        { method: 'POST', path: '/oauth2/token', desc: '令牌端点（授权码 / 刷新令牌）' },
        { method: 'GET / POST', path: '/oauth2/userinfo', desc: '用户信息端点' },
        { method: 'GET', path: '/oauth2/jwks', desc: 'JWKS 公钥集合' },
        { method: 'POST', path: '/oauth2/revoke', desc: '令牌撤销端点' },
        { method: 'GET', path: '/logout', desc: '单点登出端点' },
      ],

      tokenFields: [
        { name: 'access_token', desc: 'RS256 JWT（typ=at+jwt），用于调用 userinfo' },
        { name: 'token_type', desc: '固定 Bearer' },
        { name: 'expires_in', desc: 'access_token 有效期（秒），默认 3600' },
        { name: 'scope', desc: '本次实际授予的 scope' },
        { name: 'id_token', desc: 'RS256 JWT，含用户身份声明；仅 openid scope 时签发' },
        { name: 'refresh_token', desc: '仅 offline_access scope 时签发，每次刷新轮换' },
      ],

      claims: [
        { name: 'iss', desc: '签发者，等于 Issuer' },
        { name: 'sub', desc: '用户唯一标识' },
        { name: 'aud', desc: '受众，等于 client_id' },
        { name: 'azp', desc: '授权方 client_id' },
        { name: 'iat / exp', desc: '签发与过期时间（Unix 秒）' },
        { name: 'auth_time', desc: '用户认证时间' },
        { name: 'nonce', desc: '授权请求中的 nonce' },
        { name: 'email / email_verified', desc: '邮箱与验证状态（需 email scope）' },
        { name: 'name / picture', desc: '姓名与头像（需 profile scope）' },
      ],

      scopes: SCOPE_DEFINITIONS,

      prompts: [
        { name: 'none', desc: '不显示交互；未登录返回 login_required，未同意返回 consent_required' },
        { name: 'login', desc: '强制重新输入账号密码' },
        { name: 'consent', desc: '强制显示同意页' },
        { name: 'select_account', desc: '切换账户（与 login 共用重新认证路径）' },
      ],

      captchaFlowSteps: [
        { n: '1', title: '创建验证器', desc: '在控制台「验证码验证器」创建验证器并绑定一个客户端；保存 keyId 与 keySecret（secret 只显示一次）。' },
        { n: '2', title: '获取挑战', desc: '服务端调用 GET /captcha/challenge，按题型返回参数（滑块：图片与遮罩；点选：chars / icons 与顺序；旋转：随机角度；算术：算式），交给前端组件（不要暴露 keySecret）。' },
        { n: '3', title: '用户完成验证', desc: '按题型交互（滑块 / 按序点选 / 旋转 / 输入算式结果），前端把 id 与 answer 提交到 POST /captcha/verify 做预校验；成功后才返回 targetX（滑块吸附动画用）。' },
        { n: '4', title: '登录时二次校验', desc: '表单提交时服务端再次调用 POST /captcha/verify 并带 purpose:"login" 一次性消费挑战，失败则拒绝登录。' },
        { n: '5', title: '查看用量', desc: '签发 / 通过 / 失败 / 白名单免验证都会记录；在验证器的「用量」页查看通过率、7 天趋势与最近记录。' },
      ],

      captchaEndpoints: [
        { method: 'GET', path: '/captcha/challenge', desc: '签发挑战：keyId、keySecret、clientId 作为查询参数；返回 id、type（slider / click / icon / rotate / math）与对应题型参数', auth: '验证器 keyId + keySecret' },
        { method: 'POST', path: '/captcha/verify', desc: '校验答案：JSON { keyId, keySecret, id, answer, purpose? }；answer 随题型为滑块 x、点选坐标数组、旋转角度或算术结果；返回 { ok, targetX? }', auth: '验证器 keyId + keySecret' },
      ],

      captchaErrors: [
        { name: 'invalid_key', desc: '验证器凭证无效（keyId 不存在或 keySecret 错误，HTTP 400）' },
        { name: 'disabled', desc: '验证器已停用' },
        { name: 'client_mismatch', desc: '传入的 clientId 与该验证器绑定的客户端不一致' },
        { name: 'ip_blacklisted', desc: '当前 IP 命中验证器黑名单，直接拒绝' },
        { name: 'bypass', desc: '白名单 IP：challenge 返回 { bypass: true }，接入方可直接放行' },
        { name: 'ok: false', desc: 'verify 返回校验失败（位置超出容差、挑战已过期/已使用或不存在）' },
        { name: 'targetX', desc: '仅在 verify 成功时返回的缺口 X 坐标（原图 320 宽坐标系），用于前端吸附动画' },
      ],

      captchaSample: `// 服务端代理验证码：keyId / keySecret 只保存在服务端，不要下发到浏览器
const CAPTCHA = {
  issuer: 'https://sso.example.com',
  keyId: 'cvk_xxxxxxxxxxxxxxxx',
  keySecret: 'cvs_xxxxxxxxxxxxxxxx',
  clientId: 'your-client-id',
};

// 1) 浏览器请求自家后端，由后端转发获取挑战
app.get('/api/captcha/challenge', async (req, res) => {
  const url = new URL('/captcha/challenge', CAPTCHA.issuer);
  url.searchParams.set('keyId', CAPTCHA.keyId);
  url.searchParams.set('keySecret', CAPTCHA.keySecret);
  url.searchParams.set('clientId', CAPTCHA.clientId);
  const upstream = await fetch(url);
  res.status(upstream.status).json(await upstream.json());
  // 返回：{ id, mode: 'image', imageUrl, holeImage, pieceImage, pieceY, ... }
  // 注意：默认模式不包含缺口坐标 puzzleX/puzzleY
});

// 2) 前端使用滑块组件（引入 /assets/captcha.css 与 /assets/captcha.js）：
//    <div class="captcha-box" data-captcha="1" data-endpoint="/api/captcha" data-state="idle">...</div>
//    验证通过后 hidden 字段 captcha_id / captcha_answer 随表单提交。

// 3) 登录提交时做一次性二次校验
app.post('/login', async (req, res) => {
  const { email, password, captcha_id, captcha_answer } = req.body;
  const check = await fetch(CAPTCHA.issuer + '/captcha/verify', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      keyId: CAPTCHA.keyId,
      keySecret: CAPTCHA.keySecret,
      id: captcha_id,
      answer: captcha_answer,
      purpose: 'login',
    }),
  });
  const result = await check.json();
  if (!result.ok) return res.status(400).send('安全验证失败，请重试');
  // ...校验邮箱密码并建立你自己的会话
});`,

      errorCodes: [
        { name: 'invalid_request', desc: '缺少或重复参数、格式错误', where: '授权 / 令牌端点' },
        { name: 'invalid_client', desc: '客户端认证失败（HTTP 401）', where: '令牌 / 撤销端点' },
        { name: 'invalid_grant', desc: '授权码无效/过期/已用，PKCE 或 redirect_uri 不匹配', where: '令牌端点' },
        { name: 'unsupported_grant_type', desc: '不支持的 grant_type', where: '令牌端点' },
        { name: 'invalid_scope', desc: '请求了未被允许的 scope', where: '授权 / 令牌端点' },
        { name: 'unsupported_response_type', desc: 'response_type 不是 code', where: '授权端点' },
        { name: 'access_denied', desc: '用户拒绝授权', where: '授权端点回调' },
        { name: 'login_required', desc: 'prompt=none 且用户未登录', where: '授权端点回调' },
        { name: 'consent_required', desc: 'prompt=none 且用户未同意', where: '授权端点回调' },
        { name: 'invalid_token', desc: 'Bearer Token 无效或过期（HTTP 401）', where: 'UserInfo' },
        { name: 'insufficient_scope', desc: '缺少 openid scope（HTTP 403）', where: 'UserInfo' },
        { name: 'server_error', desc: '服务端内部错误', where: '各端点' },
      ],

      pitfalls: [
        { title: 'redirect_uri 必须完全一致', desc: '包括协议、主机、端口、路径和大小写；多一个斜杠或查询串都会被拒绝。' },
        { title: '授权码只能用一次', desc: '兑换失败后不要用同一个 code 重试；重新发起授权。失败尝试不会消费授权码。' },
        { title: '先校验 state 再用 code', desc: 'state 不匹配说明可能被 CSRF 攻击，必须立即中止。' },
        { title: 'nonce 不能省略', desc: 'nonce 会写入 ID Token，不校验就无法防止令牌重放。' },
        { title: 'client_secret 不要放到浏览器', desc: '令牌交换必须在服务端完成；Basic 凭证需先 URL 编码再 base64。' },
        { title: '刷新令牌会轮换', desc: '每次刷新都返回新 refresh_token，务必写回；旧令牌重用会撤销整个家族。' },
        { title: '按 kid 选 JWKS 公钥', desc: '不要固定用第一个公钥；kid 可能在密钥轮换时变化。' },
        { title: '不要硬编码端点', desc: '从发现文档读取端点；部署域名变化时可平滑切换。' },
      ],
    });
  });
}