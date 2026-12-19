/**
 * 真实联调脚本（可选，用于在 Aurora ID 与本示例 RP 都运行后做一次端到端冒烟）。
 *
 * 流程：RP /login → Aurora ID /oauth2/auth →（必要时）登录 / 同意授权
 *      → RP /callback → 资料页 → POST /refresh → GET /logout → Aurora ID /logout → 回到 RP 首页
 *
 * 用法：
 *   1) 在项目根执行 npm run seed && npm start（默认 http://localhost:4000）
 *   2) 另开终端执行 npm run demo:rp（默认 http://localhost:4100）
 *   3) node examples/rp-demo/test/live-check.mjs
 *
 * 可用环境变量覆盖：AURORA_ISSUER、RP_BASE_URL、RP_CLIENT_ID、RP_DEMO_EMAIL、RP_DEMO_PASSWORD。
 * 演示账号与 issuer 缺省从 data/seed.json 读取。脚本会在 Aurora ID 中登录演示账号并授予 demo-web-app 授权。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SEED_FILE = path.resolve(__dirname, '..', '..', '..', 'data', 'seed.json');

let seed = {};
try {
  seed = JSON.parse(fs.readFileSync(SEED_FILE, 'utf8'));
} catch {
  seed = {};
}

const issuer = String(process.env.AURORA_ISSUER || seed.issuer || 'http://localhost:4000').replace(/\/+$/, '');
const rpBase = String(process.env.RP_BASE_URL || 'http://localhost:4100').replace(/\/+$/, '');
const clientId = String(process.env.RP_CLIENT_ID || seed.demoClient?.clientId || 'demo-web-app');
const email = String(process.env.RP_DEMO_EMAIL || seed.demoUser?.email || 'alice@aurora.dev');
const password = String(process.env.RP_DEMO_PASSWORD || seed.demoUser?.password || 'Aurora#2026');

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function step(message) {
  console.log('  · ' + message);
}

function mask(url) {
  return String(url).replace(/(code|id_token_hint|state|nonce|access_token)=[^&]+/g, '$1=…');
}

/** 跨域名共享的极简 cookie jar（localhost 上 cookie 不区分端口，名字也不冲突）。 */
function cookieJar() {
  const jar = new Map();
  return {
    apply(response) {
      for (const raw of response.headers.getSetCookie()) {
        const [pair, ...attrParts] = raw.split(';');
        const index = pair.indexOf('=');
        if (index < 0) continue;
        const name = pair.slice(0, index).trim();
        const value = pair.slice(index + 1).trim();
        const attrs = attrParts.map((part) => part.trim().toLowerCase());
        const maxAge = attrs.find((part) => part.startsWith('max-age='));
        if (maxAge && Number(maxAge.slice(8)) <= 0) jar.delete(name);
        else jar.set(name, decodeURIComponent(value));
      }
    },
    header() {
      return [...jar.entries()].map(([name, value]) => name + '=' + value).join('; ');
    },
    get(name) {
      return jar.get(name);
    },
  };
}

async function request(url, jar, options = {}) {
  const headers = {};
  if (jar.header()) headers.Cookie = jar.header();
  const response = await fetch(url, { method: options.method ?? 'GET', body: options.body, headers: { ...headers, ...(options.headers ?? {}) }, redirect: 'manual' });
  jar.apply(response);
  return response;
}

const get = (url, jar) => request(url, jar);
const postForm = (url, jar, form) => request(url, jar, {
  method: 'POST',
  body: new URLSearchParams(form).toString(),
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
});

function extractHidden(html, name) {
  const match = new RegExp('name="' + name + '" value="([^"]*)"').exec(html);
  return match ? match[1] : '';
}

/**
 * 从授权端点一路跟随重定向，必要时填写 Aurora ID 的登录表单与同意页，
 * 直到回到 RP 的 /callback，返回回调 URL。
 */
async function followAuthorize(startUrl, jar, maxHops = 14) {
  let current = startUrl;
  for (let hop = 0; hop < maxHops; hop += 1) {
    const response = await get(current, jar);
    const location = response.headers.get('location');
    const contentType = response.headers.get('content-type') ?? '';

    if (response.status === 200 && contentType.includes('text/html')) {
      const html = await response.text();

      if (html.includes('action="/oauth2/consent"')) {
        const csrf = extractHidden(html, '_csrf');
        const requestId = extractHidden(html, 'request_id');
        assert(csrf && requestId, '未能从同意页解析 _csrf / request_id');
        step('Aurora ID 同意授权页：POST /oauth2/consent（decision=allow）');
        const consent = await postForm(issuer + '/oauth2/consent', jar, { _csrf: csrf, request_id: requestId, decision: 'allow' });
        const next = consent.headers.get('location');
        assert(consent.status === 302 && next, '同意授权应返回 302 并带 Location，实际 HTTP ' + consent.status);
        step('同意授权 → ' + mask(next));
        if (next.startsWith(rpBase + '/callback')) return next;
        current = new URL(next, issuer).toString();
        continue;
      }

      if (html.includes('action="/login"')) {
        const csrf = extractHidden(html, '_csrf');
        const continuePath = extractHidden(html, 'continue').replace(/&amp;/g, '&');
        assert(csrf, '未能从登录页解析 _csrf');
        step('Aurora ID 登录页：POST /login（email=' + email + '）');
        const login = await postForm(issuer + '/login', jar, { _csrf: csrf, continue: continuePath, email, password });
        const next = login.headers.get('location');
        if (login.status !== 303 && login.status !== 302) {
          const body = await login.text();
          throw new Error('Aurora ID 登录失败：HTTP ' + login.status + '（' + (body.match(/邮箱或密码[^<]*/) ?? [''])[0] + '）');
        }
        step('登录成功 → ' + mask(next));
        current = new URL(next, issuer).toString();
        continue;
      }

      throw new Error('遇到未识别的页面（' + mask(current) + '）：' + html.replace(/\s+/g, ' ').slice(0, 160));
    }

    if (response.status >= 300 && response.status < 400 && location) {
      const next = new URL(location, current).toString();
      step('HTTP ' + response.status + ' ' + mask(current) + ' → ' + mask(next));
      if (next.startsWith(rpBase + '/callback')) return next;
      current = next;
      continue;
    }

    const body = await response.text();
    throw new Error('授权流程在 ' + mask(current) + ' 中断：HTTP ' + response.status + ' ' + body.replace(/\s+/g, ' ').slice(0, 200));
  }
  throw new Error('授权流程重定向次数过多');
}

async function main() {
  console.log('真实联调：Aurora ID = ' + issuer + '，RP = ' + rpBase);
  const checks = [];
  const check = (name, condition, detail = '') => {
    checks.push({ name, ok: Boolean(condition) });
    console.log((condition ? '  ✓ ' : '  ✗ ') + name + (detail ? '：' + detail : ''));
    if (!condition) throw new Error('检查失败：' + name + (detail ? '（' + detail + '）' : ''));
  };

  // 0) 基本可达性
  const discoveryResponse = await fetch(issuer + '/.well-known/openid-configuration');
  check('Aurora ID 发现文档可达', discoveryResponse.ok, 'HTTP ' + discoveryResponse.status);
  const discovery = await discoveryResponse.json();
  check('发现文档 issuer 与配置一致', discovery.issuer === issuer, String(discovery.issuer));
  for (const key of ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint', 'jwks_uri', 'end_session_endpoint']) {
    check('发现文档包含 ' + key, typeof discovery[key] === 'string' && discovery[key].length > 0);
  }
  const rpHome = await fetch(rpBase + '/');
  check('RP 首页可达', rpHome.status === 200, 'HTTP ' + rpHome.status);

  const jar = cookieJar();

  // 1) RP /login → 授权端点
  console.log('\n[1] 发起授权请求');
  const loginResponse = await get(rpBase + '/login', jar);
  check('/login 返回 302', loginResponse.status === 302, 'HTTP ' + loginResponse.status);
  const authUrl = new URL(loginResponse.headers.get('location'));
  check('授权端点为 discovery.authorization_endpoint', authUrl.origin + authUrl.pathname === discovery.authorization_endpoint, authUrl.origin + authUrl.pathname);
  for (const param of ['state', 'nonce', 'code_challenge', 'code_challenge_method', 'redirect_uri', 'client_id', 'scope', 'response_type', 'state']) {
    check('授权请求包含 ' + param, Boolean(authUrl.searchParams.get(param)));
  }
  check('code_challenge_method=S256', authUrl.searchParams.get('code_challenge_method') === 'S256');
  check('redirect_uri 与注册地址一致', authUrl.searchParams.get('redirect_uri') === rpBase + '/callback', authUrl.searchParams.get('redirect_uri') ?? '');
  check('rp_tx cookie 与 state 一致', jar.get('rp_tx') === authUrl.searchParams.get('state'));

  // 2) 跟随 Aurora ID 的登录 / 同意流程，直到回调
  console.log('\n[2] Aurora ID 授权流程（登录 / 同意如有需要）');
  const callbackUrl = new URL(await followAuthorize(authUrl.toString(), jar));
  check('回调携带 code 与 state', Boolean(callbackUrl.searchParams.get('code')) && callbackUrl.searchParams.get('state') === authUrl.searchParams.get('state'));

  // 3) RP /callback 换取令牌并建立会话
  console.log('\n[3] RP 回调：换取令牌、验签、userinfo、建立会话');
  const callbackResponse = await get(callbackUrl.toString(), jar);
  const callbackBody = callbackResponse.status === 302 ? '' : await callbackResponse.text();
  check('/callback 成功并 302 到 /', callbackResponse.status === 302 && callbackResponse.headers.get('location') === '/',
    'HTTP ' + callbackResponse.status + (callbackBody ? '，页面内容：' + callbackBody.replace(/\s+/g, ' ').replace(/<[^>]+>/g, ' ').slice(0, 240) : ''));
  check('已设置 rp_session cookie', Boolean(jar.get('rp_session')));
  check('rp_tx cookie 已清除', jar.get('rp_tx') === undefined);

  // 4) 资料页
  console.log('\n[4] 资料页内容');
  const profileResponse = await get(rpBase + '/', jar);
  const profileHtml = await profileResponse.text();
  // 可选：LIVE_CHECK_DUMP=/tmp/rp-profile.html 时把资料页 HTML 落盘，便于人工核对页面内容
  if (process.env.LIVE_CHECK_DUMP) fs.writeFileSync(process.env.LIVE_CHECK_DUMP, profileHtml);
  check('资料页返回 200', profileResponse.status === 200, 'HTTP ' + profileResponse.status);
  check('页面显示姓名', profileHtml.includes(seed.demoUser?.name || 'Alice Aurora'));
  check('页面显示邮箱', profileHtml.includes(email));
  check('页面显示 sub', /user-0001|<code>sub<\/code>/.test(profileHtml) && profileHtml.includes('<code>sub</code>'));
  for (const text of ['ID Token 声明', 'RS256', '验证结果', 'state 校验', 'PKCE', 'nonce 校验', 'userinfo', '最近一次令牌交换诊断', '最近一次令牌交换诊断', '原始 ID Token', '<details', '退出登录', 'openid email profile offline_access']) {
    check('资料页包含「' + text + '」', profileHtml.includes(text));
  }
  check('userinfo 成功并合并展示', profileHtml.includes('userinfo 已合并'));
  check('未出现 userinfo 降级提示', !profileHtml.includes('userinfo 获取失败，已降级'));
  check('页面无内联脚本 / style 属性', !/<script/i.test(profileHtml) && !/\sstyle=/.test(profileHtml));

  // 5) 刷新令牌
  console.log('\n[5] POST /refresh 刷新令牌');
  const refreshResponse = await postForm(rpBase + '/refresh', jar, {});
  if (refreshResponse.status === 302) {
    check('刷新令牌成功并 302 到 /', refreshResponse.headers.get('location') === '/');
    const profileAfterRefresh = await (await get(rpBase + '/', jar)).text();
    check('资料页出现「最近一次刷新令牌」诊断', profileAfterRefresh.includes('最近一次刷新令牌'));
    check('refresh_token 已轮换写回', profileAfterRefresh.includes('refresh_token 已轮换'));
  } else {
    const refreshHtml = await refreshResponse.text();
    check('刷新令牌成功（可选加分项）', false, 'HTTP ' + refreshResponse.status + '，' + refreshHtml.replace(/\s+/g, ' ').replace(/<[^>]+>/g, ' ').slice(0, 240));
  }

  // 6) 单点登出
  console.log('\n[6] GET /logout 单点登出');
  const logoutResponse = await get(rpBase + '/logout', jar);
  const logoutLocation = logoutResponse.headers.get('location') ?? '';
  check('/logout 302 到 Aurora ID 登出端点', logoutResponse.status === 302 && logoutLocation.startsWith(discovery.end_session_endpoint), logoutLocation.replace(/id_token_hint=[^&]+/, 'id_token_hint=…'));
  const logoutUrl = new URL(logoutLocation);
  check('登出 URL 带 id_token_hint', Boolean(logoutUrl.searchParams.get('id_token_hint')));
  check('登出 URL 带 post_logout_redirect_uri', logoutUrl.searchParams.get('post_logout_redirect_uri') === rpBase + '/');
  check('登出 URL 带 client_id', logoutUrl.searchParams.get('client_id') === clientId);
  check('RP 会话 cookie 已清除', jar.get('rp_session') === undefined);

  const asLogout = await get(logoutUrl.toString(), jar);
  check('Aurora ID 登出后跳回 RP 根地址', asLogout.status === 302 && new URL(asLogout.headers.get('location') ?? '', issuer).toString() === rpBase + '/', 'HTTP ' + asLogout.status + ' → ' + (asLogout.headers.get('location') ?? ''));
  const rpAfterLogout = await get(rpBase + '/', jar);
  check('RP 首页回到未登录落地页', rpAfterLogout.status === 200 && (await rpAfterLogout.text()).includes('使用 Aurora ID 登录'));
  const accountAfterLogout = await get(issuer + '/account', jar);
  const accountLocation = accountAfterLogout.headers.get('location') ?? '';
  check('Aurora ID 会话已清除（/account 跳回登录页）', (accountAfterLogout.status === 302 || accountAfterLogout.status === 303) && accountLocation.includes('/login'), 'HTTP ' + accountAfterLogout.status + ' → ' + accountLocation);

  console.log('\n全部 ' + checks.length + ' 项检查通过。');
}

main().catch((error) => {
  console.error('\n联调失败：' + (error && error.message ? error.message : String(error)));
  process.exit(1);
});
