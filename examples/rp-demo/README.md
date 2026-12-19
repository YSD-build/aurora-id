# Aurora 示例应用（examples/rp-demo）

Aurora ID 的演示依赖方（Relying Party）应用：用标准的 **OAuth 2.0 授权码 + PKCE + OpenID Connect** 流程接入认证服务器，复用项目自研框架（`src/framework/index.js`）与自研 JWT 实现（`src/crypto/jwt.js`），**零 npm 依赖**。

> 这是一个演示应用：会话与登录事务都保存在进程内存里，RP 重启后需要重新登录；它不保存密码，也不展示 access_token / refresh_token 原文。

## 快速开始

在项目根目录（克隆后的仓库目录）：

```bash
# 1) 准备演示数据（幂等）：演示用户、示例应用 demo-web-app，并写入 data/seed.json
npm run seed

# 2) 启动 Aurora ID 认证服务器（默认 http://localhost:4000）
npm start

# 3) 另开一个终端，启动本示例应用（默认 http://localhost:4100）
npm run demo:rp
# 等价于：node examples/rp-demo/server.js
```

打开 <http://localhost:4100/>，点击「使用 Aurora ID 登录」。首次登录时在 Aurora ID 同意授权后，会跳回本应用并展示用户资料、ID Token 声明、验签结果与令牌交换诊断。

- 演示账号：`data/seed.json` 的 `demoUser.email` / `demoUser.password`（默认 `alice@aurora.dev` / `Aurora#2026`）。
- 示例应用：`demo-web-app`，已注册回调 `http://localhost:4100/callback` 与登出后跳转地址 `http://localhost:4100/`。
- 启动时终端会打印访问地址、issuer、clientId、回调地址与凭据来源。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RP_PORT` | `4100` | 监听端口 |
| `RP_HOST` | `127.0.0.1` | 监听主机 |
| `RP_BASE_URL` | `http://localhost:RP_PORT` | 对外基地址；决定 `redirect_uri`（`RP_BASE_URL + '/callback'`）与登出后跳转地址（`RP_BASE_URL + '/'`） |
| `AURORA_ISSUER` | `data/seed.json` 的 `issuer`，否则 `http://localhost:4000` | Aurora ID 的 issuer；发现文档地址为 `{issuer}/.well-known/openid-configuration` |
| `RP_CLIENT_ID` | `data/seed.json` 的 `demoClient.clientId`，否则 `demo-web-app` | 客户端 ID |
| `RP_CLIENT_SECRET` | `data/seed.json` 的 `demoClient.clientSecret` | 机密客户端密钥（client_secret_basic）；两者都没有时启动会报错退出 |
| `RP_SEED_FILE` | `<项目根>/data/seed.json` | 可选，自定义种子文件路径（测试用） |

优先级：环境变量 > `data/seed.json` > 内置默认值。

### 使用非 4100 端口

回调地址必须与在 Aurora ID 注册的 `redirect_uri` **完全一致**。如果改用其他端口（例如 `RP_PORT=4200`）：

1. 在 Aurora ID 开发者控制台为 `demo-web-app` 添加回调地址 `http://localhost:4200/callback`，以及（如需单点登出跳回）登出后跳转地址 `http://localhost:4200/`；或重新运行 `npm run seed`（seed 会按默认 4100 端口重建示例应用，注意会覆盖手工修改）。
2. 启动时同步设置：
   ```bash
   RP_PORT=4200 RP_BASE_URL=http://localhost:4200 npm run demo:rp
   ```
3. 若 `RP_HOST` / `RP_BASE_URL` 的主机名不同（如 `127.0.0.1` 与 `localhost`），`RP_BASE_URL` 的主机名必须与已注册回调地址一致。

## 目录结构

```text
examples/rp-demo/
├── server.js                 # 入口：路由、会话中间件、回调编排、刷新与登出
├── lib/
│   ├── config.js             # 配置加载（环境变量 + seed 回退）
│   ├── oauth.js              # OIDC 客户端：发现文档、JWKS、令牌端点、userinfo、ID Token 验证
│   ├── security.js           # 随机令牌、PKCE S256、常量时间比较
│   ├── store.js              # 内存 pending 事务与 RP 会话
│   ├── view.js               # 页面视图模型（模板引擎不支持表达式，格式化在此完成）
│   └── format.js             # 时间 / 时长格式化
├── views/
│   ├── layout.html           # 页面骨架（顶栏、页脚、CSP 兼容：无内联脚本/样式）
│   ├── home.html             # 未登录落地页（登录按钮 + 流程说明 + 接入配置）
│   ├── profile.html          # 已登录资料页（身份、验证结果、诊断、声明、令牌摘要、原始 ID Token）
│   └── error.html            # 错误页
├── public/
│   ├── style.css             # 蓝白风格样式，经 app.static('/assets', publicDir) 提供
│   └── favicon.svg
├── test/
│   ├── mock-oauth-server.mjs # 测试用最小 mock 认证服务器
│   ├── rp-flow.test.mjs      # 端到端测试（mock AS + 真实 RP 子进程，node:test）
│   └── live-check.mjs        # 对运行中的真实 Aurora ID + RP 的联调脚本
└── README.md
```

## 页面与路由

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 未登录：落地页（标题「Aurora 示例应用」、说明、「使用 Aurora ID 登录」按钮、流程简述）；已登录：资料页 |
| GET | `/login` | 生成 `state` / `nonce` / PKCE，写 pending 与 `rp_tx` cookie，302 到授权端点；已有有效会话时直接 302 到 `/` |
| GET | `/callback` | 校验 `error`、`state` 与 cookie、pending；服务端换取令牌；验证 ID Token；调用 userinfo；建立会话；302 到 `/` |
| POST | `/refresh` | （可选加分项）用 `refresh_token` 刷新令牌并更新会话；未登录返回 401 错误页 |
| GET | `/logout` | 清除 RP 会话与 cookie；有 `id_token` 时 302 到 `{issuer}/logout?id_token_hint=...&post_logout_redirect_uri=...&client_id=...`；否则 302 到 `/` |
| GET | `/assets/style.css` | 静态样式（由框架 `app.static` 提供） |

## 登录流程

```text
浏览器              RP（:4100）                         Aurora ID（:4000）
  │ GET /login        │                                      │
  │──────────────────▶│ 生成 state/nonce/code_verifier       │
  │                   │ pending[state] + rp_tx cookie        │
  │ 302 授权端点       │                                      │
  │◀──────────────────│                                      │
  │ GET /oauth2/auth?response_type=code&...&code_challenge=S256
  │─────────────────────────────────────────────────────────▶│ 用户登录 + 同意授权
  │ 302 /callback?code=...&state=...                         │
  │◀─────────────────────────────────────────────────────────│
  │ GET /callback?code&state                                 │
  │──────────────────▶│ 校验 state == rp_tx cookie            │
  │                   │ 取出并删除 pending[state]（一次性）   │
  │                   │ POST /oauth2/token（Basic + PKCE）    │
  │                   │─────────────────────────────────────▶│
  │                   │ { access_token, id_token, refresh_token }
  │                   │◀─────────────────────────────────────│
  │                   │ 取 JWKS → RS256 验签 → iss/aud/exp/nonce
  │                   │ GET /oauth2/userinfo（Bearer）        │
  │                   │─────────────────────────────────────▶│
  │                   │ 建立 RP 会话 + rp_session cookie      │
  │ 302 /             │                                      │
  │◀──────────────────│                                      │
```

## 实现要点

### 1. 授权请求（`GET /login`）

- `state` = `randomBytes(24).toString('base64url')`（32 字符）；`nonce` = `randomBytes(16).toString('base64url')`；`code_verifier` = `randomBytes(32).toString('base64url')`（43 字符）。
- `code_challenge` = `base64url(sha256(code_verifier))`，`code_challenge_method=S256`。
- `{ state, nonce, codeVerifier, createdAt, expiresAt }` 存入内存 pending（key=state，10 分钟过期）；`rp_tx=<state>` cookie 为 `HttpOnly; SameSite=Lax; Path=/callback; Max-Age=600`。
- 授权参数：`response_type=code`、`client_id`、`redirect_uri`、`scope=openid email profile offline_access`、`state`、`nonce`、`code_challenge`、`code_challenge_method=S256`。
- 授权端点来自发现文档（首次使用时拉取并缓存 5 分钟）；发现文档的 `issuer` 必须与配置的 issuer 完全一致，否则中止。

### 2. 回调（`GET /callback`）

按顺序处理，任何一步失败都渲染错误页并给出明确原因：

1. `error` 参数：显示错误页并透传 `error_description`（`error` / `error_description` 以代码块展示），同时作废对应 pending 并清除 `rp_tx`。
2. `state` 与 `rp_tx` cookie 常量时间比对；缺失或不一致 → 「state 校验失败」（`invalid_state`）。
3. 取出并删除 pending（**一次性**，无论后续成败）：不存在 → `transaction_not_found`；过期 → `transaction_expired`。
4. 缺少 `code` → 「缺少授权码」（`missing_code`）。
5. 服务端 `POST {token_endpoint}`：`Content-Type: application/x-www-form-urlencoded`，`Authorization: Basic base64(encodeURIComponent(client_id) + ':' + encodeURIComponent(client_secret))`，body 为 `grant_type=authorization_code`、`code`、`redirect_uri`、`code_verifier`。**只调用一次**，非 2xx 或响应含 `error` → 错误页展示 `error` / `error_description`，绝不重试同一个 `code`。
6. 验证 `id_token`：
   - 算法必须为 `RS256`（显式拒绝 `none` / `HS256` 等）；
   - 从 `jwks_uri` 取 `{ keys: [...] }`，按 `header.kid` 选出 RSA 公钥（未知 kid 时强制刷新 JWKS 重试一次），仅取 `kty/n/e` 交给 `crypto.createPublicKey({ key: jwk, format: 'jwk' })` 还原；
   - 调用 `src/crypto/jwt.js` 的 `verifyJwt(idToken, { publicKey, algorithms: ['RS256'] })` 验签；
   - 校验 `iss === issuer`、`aud` 包含 `client_id`（多受众且带 `azp` 时要求 `azp === client_id`）、`sub` 非空、`exp > now`、`nonce` 与本次授权请求一致（常量时间比较）；全部失败原因一次性列出。
7. 调用 `userinfo`（`Authorization: Bearer <access_token>`）：
   - 成功且 `sub` 与 ID Token 一致 → 合并展示（userinfo 字段优先，`sub` 以 ID Token 为准）；
   - 网络错误 / 超时 / 非 2xx / 非法 JSON → **降级**为仅使用 ID Token 声明，资料页顶部黄色提示并在验证清单中标注「已降级」；
   - `sub` 不一致属于完整性问题：不降级，直接中止登录（`userinfo_sub_mismatch`）。
8. 新建 RP 会话：`sessionId = randomBytes(32).toString('base64url')`，`rp_session` cookie 为 `HttpOnly; SameSite=Lax; Path=/; Max-Age=28800`；清除 `rp_tx`；302 到 `/`。若浏览器原本带着旧会话，先销毁旧会话。

所有对外网络调用（发现文档、JWKS、令牌端点、userinfo）都用 Node 内置 `fetch`，超时为 `AbortSignal.timeout(5000)`。错误页与资料页均不展示 `access_token` / `refresh_token` / `client_secret` 原文。

### 3. RP 会话

```js
// store.js 中的会话结构（Map<sessionId, session>）
{
  user,                // ID Token 声明与 userinfo 合并后的资料
  idToken, idTokenClaims,
  accessToken, accessTokenClaims, accessTokenJwt,  // accessTokenJwt 仅用于展示解码结果
  tokenType, scope, expiresIn, refreshToken,
  userinfo,            // { ok, status, reason, data }
  diagnostics,         // 最近一次令牌交换的诊断信息
  createdAt, expiresAt,
}
```

- 会话 ID 与 pending 都在内存 Map 中；**RP 重启后会话与未完成的登录事务都会失效**，这是演示应用的预期行为。
- 会话最长 8 小时；过期会话在读取时被清理。`/login` 与 `/callback` 会顺带清理过期的 pending / 会话。

### 4. 资料页

- **登录身份**：姓名、邮箱、邮箱是否验证、`sub`、`updated_at` / `picture`（如有），每个字段标注来源（`userinfo`、`ID Token` 或两者）。
- **验证结果清单**：state 校验、PKCE（S256）、ID Token RS256 验签、iss、aud、exp、nonce、userinfo（通过 / 已降级）。
- **最近一次令牌交换诊断**：交换时间、令牌端点、HTTP 状态与耗时、`token_type / expires_in`、是否颁发 refresh_token、授权码使用次数、签名 alg/kid、userinfo 状态、回调总耗时；刷新过令牌时追加「最近一次刷新令牌」。
- **ID Token 声明表格**：`iss / aud / sub / iat / exp / auth_time / nonce / email / email_verified / name / picture` 及其他声明；`iat / exp / auth_time / updated_at` 转为 `YYYY-MM-DD HH:mm:ss UTC（xx 后/前）` 的可读时间。
- **Access Token 摘要**：`token_type`、`scope`、`expires_in`、是否颁发 refresh_token、令牌形式与长度；若是 JWT，额外展示 header / payload 的解码结果（HTML 转义输出，不展示令牌原文）。
- **原始 ID Token**：`<details>` 折叠展示（`<pre>` 等宽字体、自动换行）。
- 按钮：「退出登录」→ `GET /logout`；有 refresh_token 时显示「刷新令牌」表单（`POST /refresh`）。

### 5. 刷新令牌（可选加分项，已实现）

- `POST /refresh` 要求有效 RP 会话与 `refresh_token`，向令牌端点发送 `grant_type=refresh_token`（同样的 `client_secret_basic`）。
- 更新 `accessToken` / `accessTokenClaims` / `scope` / `expiresIn`；若响应带新 `refresh_token` 则**写回轮换后的值**（未返回则保留旧值）。
- 若响应带新 `id_token`：仍验证 RS256 签名与 iss/aud/exp/sub，但按 OIDC Core 12.2 不要求 nonce（跳过 nonce 比对）；并用新声明 + 已缓存 userinfo 重新合并用户资料。
- 刷新失败时保留当前会话，渲染错误页展示 `error` / `error_description`。
- 表单依赖 `SameSite=Lax` cookie 与 `form-action 'self'`；演示应用未额外加 CSRF token。

### 6. 单点登出（`GET /logout`）

- 先删除 RP 会话、清除 `rp_session` 与 `rp_tx` cookie；
- 若会话中有 `id_token`：302 到 `end_session_endpoint`（优先使用发现文档中的值，否则 `{issuer}/logout`），参数为 `id_token_hint`、`post_logout_redirect_uri={RP_BASE_URL}/`、`client_id`；
- 否则直接 302 到 `/`。Aurora ID 清除自身会话后跳回 `RP_BASE_URL + '/'`，此时 RP 显示未登录落地页。

### 7. 安全与 CSP

- 模板不含内联脚本、`<style>` 或 `style=` 属性；样式只来自 `/assets/style.css`，符合框架下发的 `Content-Security-Policy: ... style-src 'self'; script-src 'self' ...`。
- 所有模板输出默认 HTML 转义；`{{{body}}}` 仅用于框架渲染出的子视图内容。
- 响应默认 `Cache-Control: no-store`（框架行为），回调与资料页不会被缓存。
- `rp_session` / `rp_tx` 均为 `HttpOnly`、`SameSite=Lax`；授权码、令牌、client_secret 不写入日志与页面。
- 错误页不会把未知异常堆栈暴露给浏览器（未知异常交给框架 500 错误页）。

## 测试

### 1. 端到端测试（mock 认证服务器，无需启动 Aurora ID）

```bash
node --test examples/rp-demo/test/rp-flow.test.mjs
```

测试会启动最小 mock 认证服务器与真实的 `server.js` 子进程（随机端口），用 `fetch` 管理 cookie，覆盖：

- 完整授权码 + PKCE 流程（授权参数、`rp_tx` / `rp_session` cookie 属性、Basic 认证、`code_verifier` 与 `code_challenge` 匹配、资料页内容、`<details>`、不展示 access_token 原文、无内联脚本/样式、静态 CSS、已登录访问 `/login` 回首页）
- 落地页、无效会话回落、404、未登录 `/logout`
- 回调 `error` 透传、state / cookie 不一致、缺少 `code`
- 登录事务与授权码一次性（重放被拒、不再调用令牌端点）
- 令牌端点错误（不重试同一个 code）
- nonce / aud / iss 不匹配、签名被篡改
- userinfo 失败降级与页面标注
- `POST /refresh` 刷新与 refresh_token 轮换（以及未登录返回 401）
- `GET /logout` 清除会话并带正确参数跳转登出端点

### 2. 真实联调脚本（Aurora ID 与 RP 都已运行）

```bash
# 终端 1：npm run seed && npm start      （Aurora ID :4000）
# 终端 2：npm run demo:rp                （示例 RP :4100）
node examples/rp-demo/test/live-check.mjs
```

脚本会以 seed 中的演示账号登录 Aurora ID、在同意页点击允许（如需要），依次验证：发现文档、授权请求参数、回调建会话、资料页内容、刷新令牌、单点登出，以及登出后 Aurora ID 会话失效。可覆盖环境变量：`AURORA_ISSUER`、`RP_BASE_URL`、`RP_CLIENT_ID`、`RP_DEMO_EMAIL`、`RP_DEMO_PASSWORD`。

> 说明：真实联调脚本会登录演示账号并授权 `demo-web-app`，从而在 Aurora ID 中产生会话、授权同意与审计记录。

## 已知限制

- 会话与 pending 存在内存中，单进程；多实例部署或重启后失效（演示应用不引入外部存储）。
- 未实现授权码并发重放检测、令牌吊销（`/oauth2/revoke`）、`prompt` / `login_hint` 等可选参数，也未实现 front-channel / back-channel 登出通知。
- `POST /refresh` 未加独立 CSRF token（依赖 `SameSite=Lax` 与同源表单）；真实生产应用应补充。
- 时间比较对 expires 不设时钟容差（RP 与认证服务器通常在同一台主机）；跨机部署时可按需加入 `clockTolerance`。
- 刷新令牌失败（如 `invalid_grant`）时不会自动清除 RP 会话，仅展示错误页，由用户决定是否重新登录。
