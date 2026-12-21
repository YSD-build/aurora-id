# Aurora 测试应用（examples/test-app）

一个"普通业务系统"样子的测试应用，用来同时验证 **本应用自己的账号密码登录** 与 **Aurora ID 第三方登录（OAuth 2.0 授权码 + PKCE + OpenID Connect）**。

## 功能

| 路径 | 说明 |
| --- | --- |
| `GET /` | 主页：介绍 + **登录入口**（未登录显示"登录"按钮；已登录显示"进入控制台"） |
| `GET /login` | 登录页：上方是**本应用账号密码表单**；下方"其他登录方式"里是 **使用 Aurora ID 登录** 按钮 |
| `POST /login` | 本地账号密码登录（校验 CSRF；成功后建立本应用会话并 303 跳转控制台） |
| `GET /auth/aurora` | 发起 Aurora ID 授权：生成 `state` / `nonce` / PKCE `code_verifier`（S256），302 跳转认证中心授权端点 |
| `GET /callback` | 授权回调：校验 `state` 与一次性事务 Cookie；服务端用授权码 + `code_verifier` 换取令牌；用发现文档 + JWKS 校验 ID Token（RS256 验签 + `iss/aud/exp/nonce`）；调用 userinfo（失败降级为仅用 ID Token 声明）；建立本应用会话 |
| `GET /console` | 控制台：展示**登录时间**（北京时间 `YYYY-MM-DD HH:mm:ss`）、当前账户、登录方式（本应用账号密码 / Aurora ID 单点登录）以及**退出登录**按钮 |
| `POST /logout` | 退出登录：清除本应用会话；如果本次是 Aurora ID 登录，会经 `id_token_hint` 跳转认证中心 `/logout` 同时单点登出 Aurora ID |
| `GET /healthz` | 健康检查 |

本地测试账号（写死在 `server.js` 的 `LOCAL_USERS`，可在源码中修改）：

| 邮箱 | 密码 | 姓名 |
| --- | --- | --- |
| `tester@test.local` | `Test#2026` | 测试用户 |
| `admin@test.local` | `Admin#2026` | 管理员 |

登录页会把第一个本地测试账号作为提示显示出来。

## 运行

```bash
# 本机联调（认证中心 http://localhost:4000、Aurora 客户端 test-app 的密钥在 data/seed.json）
npm run seed
npm start                    # 终端 1：认证中心
AURORA_ISSUER=http://localhost:4000 npm run demo:test-app   # 终端 2：http://localhost:4200
```

公网部署（systemd 托管）时由 `/etc/aurora-id/test-app.env` 提供配置，当前线上地址：<https://test.tokenr.xyz>。

> 说明：test-app 默认从 `data/seed.json` 读取 `issuer` 与 `testAppClient.clientSecret`。如果 seed.json 是由公网模式的服务写入的（`issuer=https://sso.tokenr.xyz`），本机直接启动会使用公网认证中心；想强制走本机认证中心，请显式设置 `AURORA_ISSUER=http://localhost:4000`（回调地址 `http://localhost:4200/callback` 已登记在 test-app 客户端上）。

## 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `TEST_APP_PORT` | `4200` | 监听端口 |
| `TEST_APP_HOST` | `127.0.0.1` | 监听地址 |
| `TEST_APP_BASE_URL` | `http://localhost:${TEST_APP_PORT}` | 对外基地址（决定回调地址 `/callback`、登出后跳转地址 `/` 以及 Cookie 的 `Secure` 属性） |
| `AURORA_ISSUER` | seed.json 的 `issuer`，否则 `http://localhost:4000` | Aurora ID 的 issuer |
| `TEST_APP_CLIENT_ID` | `test-app`（或 seed.json） | OAuth 客户端 ID |
| `TEST_APP_CLIENT_SECRET` | seed.json 的 `testAppClient.clientSecret` | 客户端密钥（机密客户端，使用 `client_secret_basic`） |
| `TEST_APP_SCOPE` | `openid email profile` | 请求的 scope |
| `CAPTCHA_DISABLED` | 未设置 | 设为 `1` 关闭滑块验证码（自动化测试用） |
| `CAPTCHA_KEY_ID` / `CAPTCHA_KEY_SECRET` | seed.json 的 `testAppCaptcha` | 覆盖验证码验证器凭据（一般无需设置） |

## 滑块验证码

测试站点的本地账号登录已启用滑块验证码（由 `npm run seed` 自动创建验证器并写入 `data/seed.json`）。服务端持有 keySecret，前端仅通过本应用的 `/captcha/challenge` 与 `/captcha/verify` 代理访问。

交互流程（类似 Cloudflare Turnstile）：

1. 登录页先显示一条紧凑的触发卡片「☐ 请完成安全验证 · Aurora ID」
2. 点击后卡片内出现转圈与检测步骤（检测浏览器环境 → 检查网络连接 → 准备安全验证）
3. 检测完成后卡片放大展开为滑块拼图：拖动滑块把左侧拼图块嵌入右侧缺口（拼图与缺口处于同一水平高度）
4. 验证通过后显示成功提示与彩带，卡片收起为「✓ 验证通过」；失败会抖动、变红并自动换一张

缺口遮罩与拼图块由服务端裁剪生成（响应只含图片与 `pieceY`，不含缺口坐标）；验证通过后才返回 `targetX` 用于吸附动画。

组件外观参考 [AJ-Captcha](https://github.com/anji-plus/captcha)（Apache-2.0）与 CaptchaLa 演示的“空间对位”滑块设计，以原生 JS/CSS 重写并增加克制的动效（支持系统“减弱动态效果”）。样式在 `public/captcha.css`，脚本在 `public/captcha.js`，归属与修改说明见根目录 `third_party/AJ-Captcha/` 与 `THIRD_PARTY_NOTICES.md`。把图片放到主项目 `public/captcha/` 后，测试站点会自动使用。

每次签发与验证都会计入验证器用量，可在认证中心控制台 `/captcha/verifiers` 查看总览，或进入 `/captcha/verifiers/<id>/usage` 查看 7 天趋势与最近记录。

## 实现要点

- 复用自研框架 `src/framework`（路由 / 模板 / Cookie / 静态资源 / 安全响应头）与 `examples/rp-demo/lib/oauth.js`（发现文档、令牌交换、JWKS 验签、userinfo、end_session_endpoint）
- 会话与待确认事务均在**内存**中（进程重启后需重新登录；测试应用定位，不落库）
- Cookie：`testapp_session`（HttpOnly、SameSite=Lax、Path=/、8 小时）、`testapp_tx`（一次性事务，Path=/callback，10 分钟）、`testapp_csrf`（双提交 CSRF）；HTTPS 对外地址下自动带 `Secure`
- 登录后的会话记录 `loginAt`（ISO 时间），控制台按北京时间格式化展示；`method` 记录 `local` / `aurora`
- 模板与样式不含内联脚本/内联样式（沿用 CSP：`style-src 'self'; script-src 'self'`）

## 测试

```bash
node --test test/test-app.test.js    # 位于项目根目录 test/ 下：本地登录 + Aurora 登录 + 单点登出
```

测试使用临时数据目录、随机端口与真实子进程，不污染 `data/`。
