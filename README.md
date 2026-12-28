# Aurora ID — OAuth 2.0 / OpenID Connect 单点登录系统

Aurora ID 是一个**零第三方依赖**、完全使用 **Node.js 内置模块 + 自研 Web 框架**（Aurora Web Kit）实现的 OAuth 2.0 授权服务器与 OpenID Connect 1.0 身份提供方（IdP）。它提供类似 Google 账户的登录、授权同意、账户中心与开发者控制台体验：用户登录一次，即可安全访问所有接入应用（单点登录，SSO）。

> **许可**：本项目采用国际公认的 [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/deed.zh-hans)（知识共享 署名—非商业性使用—相同方式共享 4.0 国际）协议发布，原始仓库：<https://github.com/YSD-build/aurora-id>。
> 欢迎学习、参考、修改与分享（非商业用途）；**必须署名、禁止商用、相同方式共享**（详见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)）。

```
        ┌───────────────────────────────┐
        │        Aurora ID (4000)       │
        │  OAuth 2.0 + OpenID Connect   │
        │  授权码 + PKCE(S256) / RS256  │
        └───────▲───────────────┬───────┘
                │ 授权/登录/同意 │ ID Token / access_token / refresh_token
   ┌────────────┴────┐   ┌──────▼───────────────┐
   │  浏览器（用户）   │──▶│ 你的应用 RP（如 4100）│
   │  统一账户会话     │◀──│ 校验 ID Token + SSO   │
   └─────────────────┘   └──────────────────────┘
        ┌───────────────────────────────┐
        │        开发者控制台 /apps      │  创建应用、管理回调地址与密钥
        └───────────────────────────────┘
```

## 界面预览

| 登录页 | 授权同意页 |
| --- | --- |
| ![登录页](docs/screenshots/login.png) | ![同意页](docs/screenshots/consent.png) |

| 账户中心 | 开发者控制台 |
| --- | --- |
| ![账户中心](docs/screenshots/account.png) | ![控制台](docs/screenshots/console-apps.png) |

| 首页 | 示例 RP 资料页（验签结果） |
| --- | --- |
| ![首页](docs/screenshots/home.png) | ![示例 RP](docs/screenshots/rp-profile.png) |

**测试应用（examples/test-app）**：主页登录入口 → 登录页（本地账号密码 + 下方"其他登录方式：使用 Aurora ID 登录"）→ 控制台（登录时间 + 退出登录按钮）

| 登录页（本地账号密码 + Aurora ID 登录） | 控制台（登录时间 + 退出登录） |
| --- | --- |
| ![测试应用登录页](docs/screenshots/test-app-login.png) | ![测试应用控制台](docs/screenshots/test-app-console.png) |

| 测试应用主页 |
| --- |
| ![测试应用主页](docs/screenshots/test-app-home.png) |

**滑块验证码（Cloudflare 风格触发卡片 → 环境检测 → 放大展开，原生 JS/CSS + 动效）**：

| 初始卡片（点击开始验证） | 环境检测（转圈加载） |
| --- | --- |
| ![验证码初始卡片](docs/screenshots/test-app-captcha-default.png) | ![验证码环境检测](docs/screenshots/test-app-captcha-detecting.png) |

| 放大展开滑块拼图 | 验证失败（抖动 → 自动换图） |
| --- | --- |
| ![验证码拼图](docs/screenshots/test-app-captcha.png) | ![验证码失败](docs/screenshots/test-app-captcha-error.png) |

| 验证通过（彩带 + 脉冲环，随后收起） | 移动端（展开态） |
| --- | --- |
| ![验证码成功](docs/screenshots/test-app-captcha-success.png) | ![验证码移动端](docs/screenshots/test-app-captcha-mobile.png) |

**验证码验证器与用量统计**（<https://sso.tokenr.xyz/captcha/verifiers>）：

| 验证器列表（总览 + 每个验证器用量） | 用量详情（7 天趋势 + 最近记录） |
| --- | --- |
| ![验证码验证器列表](docs/screenshots/captcha-verifiers.png) | ![验证器用量详情](docs/screenshots/captcha-verifier-usage.png) |

**更多验证码题型**（五种题型：滑块拼图 / 文字点选 / 图标点选 / 旋转验证 / 算术验证）：

| 旋转验证（拖动滑块把图片转正） | 算术验证（输入算式结果） | 图标点选（按提示顺序点击图标） |
| --- | --- | --- |
| ![旋转验证](docs/screenshots/captcha-type-rotate.png) | ![算术验证](docs/screenshots/captcha-type-math.png) | ![图标点选](docs/screenshots/captcha-type-icon.png) |

**验证码 API 对外开放**（公开文档页 <https://sso.tokenr.xyz/captcha-api>，无需登录；5 种题型 / 两种接入模式 / 错误码 / 可复制示例）：

| 开放 API 文档（服务端调用 + 浏览器直连） | 验证器编辑：题型与允许的浏览器来源（Origin） |
| --- | --- |
| ![验证码 API 文档](docs/screenshots/captcha-api.png) | ![验证器编辑](docs/screenshots/verifier-form.png) |

**主站登录安全验证与两步验证**：

| 主站登录验证（默认始终要求，主站自有系统验证器） | 两步验证登录（TOTP / 恢复码） |
| --- | --- |
| ![主站登录验证码](docs/screenshots/login-captcha-default.png) | ![两步验证登录](docs/screenshots/mfa-login.png) |

| 文字点选验证（目标字符 + 干扰字符，标题提示点击顺序） | 文字点选验证通过 |
| --- | --- |
| ![文字点选验证码](docs/screenshots/login-captcha-click.png) | ![文字点选验证通过](docs/screenshots/login-captcha-click-success.png) |

| 二次验证设置（已开启） | 恢复码（仅显示一次） |
| --- | --- |
| ![二次验证设置](docs/screenshots/mfa-settings.png) | ![恢复码](docs/screenshots/mfa-recovery.png) |

| 开发者文档 · 验证码服务接入 |
| --- |
| ![文档验证码服务](docs/screenshots/docs-captcha.png) |

**管理后台（`/admin`，管理员角色，独立 OA 风格布局）**：

| 系统概览（顶栏 + 左侧功能导航 + 统计磁贴） | 用户管理（面板 + 数据表格） |
| --- | --- |
| ![管理后台概览](docs/screenshots/admin-overview.png) | ![用户管理](docs/screenshots/admin-users.png) |

| 客户端管理 | 审计日志 |
| --- | --- |
| ![客户端管理](docs/screenshots/admin-clients.png) | ![审计日志](docs/screenshots/admin-audit.png) |

| 用户详情 | 系统设置（强制 MFA / 主站登录验证码策略） |
| --- | --- |
| ![用户详情](docs/screenshots/admin-user-detail.png) | ![系统设置](docs/screenshots/admin-settings.png) |

**炫彩主题**（顶栏「经典 / 炫彩」切换）：

| 系统概览（炫彩） | 用户管理（炫彩） |
| --- | --- |
| ![炫彩主题概览](docs/screenshots/admin-overview-vivid.png) | ![炫彩主题用户管理](docs/screenshots/admin-users-vivid.png) |

| 客户端管理（炫彩） | 审计日志（炫彩） |
| --- | --- |
| ![炫彩主题客户端管理](docs/screenshots/admin-clients-vivid.png) | ![炫彩主题审计日志](docs/screenshots/admin-audit-vivid.png) |

| 认领动态注册应用（`/apps/claim`） |
| --- |
| ![认领应用](docs/screenshots/app-claim.png) |

**控制台侧边栏与扩展页面**（<https://sso.tokenr.xyz/console>）：

| 控制台概览（侧边栏 + 统计 + 最近活动） | 安全活动 |
| --- | --- |
| ![控制台概览](docs/screenshots/console-overview.png) | ![安全活动](docs/screenshots/console-activity.png) |

| 开发者文档 |
| --- |
| ![开发者文档](docs/screenshots/console-docs.png) |

> 截图由真实运行的认证中心与示例应用（线上 `*.tokenr.xyz`）生成。

## 功能特性

### 身份认证与账户
- 邮箱 + 密码注册与登录，密码使用 `scrypt`（N=16384, r=8, p=1, 64 字节）加盐哈希
- 服务端会话（HttpOnly + SameSite=Lax Cookie），登录成功后换发新会话（防会话固定）
- CSRF 双提交校验（登录、注册、同意、退出、控制台所有表单）
- 开放重定向防护（`continue` 只允许站内路径）
- 账户中心：个人资料、已授权应用列表、最近活动（审计日志）、撤销授权（同时撤销刷新令牌）
- 账户页与安全响应头：CSP、X-Frame-Options、nosniff、Referrer-Policy；模板自动 HTML 转义

### OAuth 2.0 / OpenID Connect（类 Google 端点）
| 能力 | 端点 | 说明 |
| --- | --- | --- |
| 发现文档 | `GET /.well-known/openid-configuration` | 同时兼容 `/.well-known/oauth-authorization-server` |
| 授权端点 | `GET /oauth2/auth` | 授权码 + PKCE；兼容 `/oauth2/v2/auth` |
| 同意提交 | `POST /oauth2/consent` | 同意页表单（允许 / 拒绝） |
| 令牌端点 | `POST /oauth2/token` | `authorization_code`、`refresh_token`；兼容 `/oauth2/v4/token` |
| 用户信息 | `GET/POST /oauth2/userinfo` | Bearer access token；兼容 `/oauth2/v2/userinfo` |
| JWKS | `GET /oauth2/jwks` | 兼容 `/oauth2/v3/certs` |
| 令牌撤销 | `POST /oauth2/revoke` | RFC 7009 |
| 登出 | `GET/POST /logout` | 站内退出 + OIDC RP-Initiated Logout |

- **授权码流程**：精确匹配 `redirect_uri`；授权码一次性（库里只存 SHA-256）、5 分钟有效、只能由其所属客户端在令牌端点兑换
- **PKCE**：仅支持 S256；公共客户端（无密钥）必须使用 PKCE；confidential 客户端可选
- **客户端认证**：`client_secret_basic`、`client_secret_post`、`none`（公共客户端）
- **ID Token**：RS256 签名（2048 位 RSA），包含 `iss/aud/sub/azp/iat/exp/auth_time/nonce` 及按 scope 决定的 `email/email_verified/name/picture`
- **Access Token**：RS256 JWT（`typ: at+jwt`），`token_use=access` 与 ID Token 区分，`jti` 支持撤销黑名单
- **刷新令牌**：`offline_access` scope 时签发；**每次刷新都轮换**，同家族重放检测——旧刷新令牌被重复使用时自动撤销整个授权家族
- **scope**：`openid`、`email`、`profile`、`offline_access`；请求 scope 必须 ⊆ 客户端在控制台被允许的 scope；userinfo 按 scope 过滤声明
- **prompt**：`none`（禁止交互：`login_required` / `consent_required`）、`login`/`select_account`（强制重新登录）、`consent`（强制显示同意页）
- **state / nonce**：授权端点原样回传 `state`；`nonce` 写入 ID Token 供 RP 校验
- **发现文档**：标准字段 + `code_challenge_methods_supported`、`prompt_values_supported`、`claims_supported` 等
- **令牌端点**严格校验 `Content-Type: application/x-www-form-urlencoded`，错误统一返回 `{ error, error_description }`，响应带 `Cache-Control: no-store` / `Pragma: no-cache`
- **RP 发起登出**：`/logout?id_token_hint=...&post_logout_redirect_uri=...&state=...`，仅允许已注册的 `post_logout_redirect_uri`

### 开发者控制台
- 登录用户在 `/apps` 创建、编辑、删除自己的 OAuth 应用
- 设置应用名称、描述、主页、多个授权回调地址与退出后跳转地址（最多各 10 个，严格校验）
- `client_id` 自动生成（`aurora-…`）；`client_secret` 仅创建或重置时显示一次，数据库中只保存 SHA-256 哈希
- 越权访问他人应用返回 404；删除应用会撤销其授权同意、刷新令牌、授权码与未决授权请求
- 详情页给出示例授权 URL 与发现文档地址
- 侧边栏导航：概览（统计 / 最近活动 / 协议端点）、我的应用、账户设置、安全活动（活动时间线与会话列表）、开发者文档
- **开发者文档**（`/docs`）是一份可直接对接的集成指南：6 步接入流程、7 组端点的完整参数表、8 段可复制的 Node.js 原生代码示例（PKCE、授权、回调校验、令牌交换、JWKS 验签、userinfo、刷新、单点登出）、令牌/声明/scope/prompt 速查、12 类错误码与 8 条常见坑；另含 **验证码服务接入章节**（创建验证器、challenge/verify、代理挑战、登录时二次校验、响应模式与限流）

### 完整协议与账户能力（四梯队）

- **账户体系**：邮箱验证、找回密码（可插拔邮件器，默认日志）、会话撤销与"退出所有其他设备"、客户端密钥轮换宽限期（旧密钥 10 分钟内仍可用）、RFC 7591 动态客户端注册
- **OAuth 协议**：RFC 7662 令牌自省、`client_credentials` 机器授权、JWKS 多密钥平滑轮换（旧公钥保留 24 小时验签）、`prompt=select_account` 账户选择页
- **工程化**：通用滑动窗口限流中间件、审计 CSV 导出（`/account/audit/export`）、CORS 白名单中间件
- **可观测性**：`GET /metrics` 输出 Prometheus 文本格式指标（运行时长、用户/客户端/会话数、按类型聚合的审计事件与验证码用量）；设置 `METRICS_TOKEN` 后需 `Authorization: Bearer <token>` 或 `?token=`
- **OpenAPI 3.0**：`GET /openapi.json` 输出机器可读文档（OIDC/OAuth、动态注册、验证码公共服务、运维端点），与发现文档保持端点一致
- **容器化部署**：`Dockerfile`（node:22-alpine，零依赖无需 npm install）+ `docker-compose.yml`（认证中心 / 示例 RP / 测试应用共享数据卷）
- **存储后端可切换**：`STORAGE_BACKEND=sqlite` 使用 `node:sqlite` 后端（与 JSON Store 同 API，每个集合一张表），默认仍为 JSON 文件
- **测试隔离**：`withAurora()` 为每个用例启动独立应用实例（独立数据目录 / Store / 限流计数），结束后自动清理；新增隔离验证用例
- **注册验证码**：注册页同样要求完成安全验证（系统验证器，挑战一次性使用），防止批量注册
- **管理员全量审计导出**：`/admin/audit/export` 按当前筛选（邮箱 / 事件类型）导出全部用户的审计 CSV，并记录导出审计
- **会话设备识别**：活动页会话列表显示浏览器与系统（轻量 UA 解析 `src/util/user-agent.js`）
- **新设备登录提醒**：同一用户此前没有相同 IP + UA 指纹的登录记录时，记录 `user.new_device` 审计并发送提醒邮件（邮件失败不影响登录）
- **强制 MFA 策略与系统设置页**：管理员在 `/admin/settings` 可开启「强制所有用户开启二次验证」；未绑定 MFA 的用户登录后只能访问 MFA 设置页（退出/语言切换除外），完成设置后恢复；设置写入 `settings` 集合并记审计
- **账户数据导出与删除**：账户页「数据与隐私」可导出个人数据 JSON（不含密码哈希 / MFA 密钥 / 恢复码），也可凭密码 + 输入 `DELETE` 永久删除账户（级联清理会话、授权、客户端、令牌、验证器与 MFA 临时记录）
- **Passkey（WebAuthn）**：零依赖服务端验证（CBOR / COSE / ES256 签名校验、challenge 一次性、origin / rpIdHash 校验）；`/account/mfa` 可注册 / 删除通行密钥，`/login` 支持「使用通行密钥登录」（`navigator.credentials`），`amr` 记录 `passkey`
- **滑块验证码服务**：多租户验证器（每用户最多 5 个、一个验证器绑定一个客户端）、自定义图片 URL、IP 白/黑名单、容差/难度/有效期设置、Key Secret 轮换；公共 API `GET /captcha/challenge` 与 `POST /captcha/verify`；控制台 `/captcha/verifiers` 管理；图片放入 `public/captcha/` 即可替换
- **服务端裁剪图片**：内置底图由服务端按随机缺口生成缺口遮罩与拼图块两张 PNG，响应只有图片与 `pieceY`，**不再下发缺口 X 坐标**；验证通过后才返回 `targetX` 供吸附动画（自定义图片 URL 自动回退兼容模式）。换图后运行 `python3 scripts/build-captcha-raw.py` 即可启用服务端裁剪
- **二次验证（TOTP）**：账户中心可开启 / 关闭 / 重新生成恢复码；支持任意 TOTP 验证器（30 秒、SHA1、6 位、±1 时间窗），8 个一次性恢复码只存哈希；登录分两步：密码通过后进入 `/login/mfa`，输入动态码（或恢复码）才建立会话；连续失败 5 次要求重新登录
- **主站自有验证系统**：Aurora ID 主站拥有独立的**系统验证器**（`cvk_aurora_login`，不占用用户配额、不暴露密钥），登录页与注册页都使用它；默认策略为**始终要求**（`LOGIN_CAPTCHA_MODE=always`），登录页默认展示验证码；管理员可在 `/admin/settings` 将策略切换为「始终要求 / 连续失败后要求 / 关闭」，并选择题型（滑块拼图 / 文字点选 / 旋转验证 / 算术验证 / 图标点选）与难度 1-5；连续失败后模式仍按 IP + 账号判定（`LOGIN_CAPTCHA_AFTER` 可调）
- **限流**：除原有登录失败限流与令牌端点限流外，验证码接口（`/captcha/*`、`/login/captcha/*`，120 次/分钟/IP）与注册、找回密码、重置密码、邮箱验证、重发验证邮件（40 次/分钟/IP）均按 IP 限流
- **邮件发送**：可插拔邮件发送器——默认写 console 日志（本地开发），配置 `SMTP_HOST` 后自动切换为零依赖 SMTP 客户端（node:net / node:tls，STARTTLS 与 AUTH LOGIN/PLAIN，UTF-8 主题 RFC 2047 编码、base64 正文）；找回密码 / 邮箱验证邮件真实发出
- **界面语言（i18n）**：中文（默认）/ English 切换，Cookie `aurora_lang` 持久化；登录、注册、找回/重置密码、错误页、MFA 登录、前台与后台导航外壳均已双语，前台页脚与后台顶栏均可切换
- **MFA 二维码**：设置页展示 otpauth:// 二维码（零依赖 QR 编码器 `src/util/qrcode.js`：字节模式、纠错 M、版本 1-10、自动掩码、SVG data URL），扫码即可添加；同时保留手动密钥与 otpauth 链接
- **验证码题型（5 种）**：
  - **滑块拼图**（slider，默认）：服务端裁剪缺口图与拼块，拖动滑块对齐缺口
  - **文字点选**（click）：图片上放置 **3 个目标字符 + 3–6 个干扰字符**（随难度增加、互不重叠），随机颜色 / 字号（24–32px）/ 旋转（±22°）；标题提示「请依次点击：A → B → C」，点击后显示剩余字符与编号点击点
  - **图标点选**（icon）：图片上放置 3 个目标图标（三角形 / 圆形 / 方形 / 星形 / 心形 / 菱形）+ 干扰图标，按提示顺序点击
  - **旋转验证**（rotate）：圆形图片随机旋转 45–315°，拖动滑块把图片转正（角度容差 ±10°）
  - **算术验证**（math）：随机生成加 / 减 / 乘算式，输入结果（答案不随挑战下发）
  - 控制台验证器表单与后台「主站登录验证码」均可选这 5 种题型；服务端统一按题型签发与校验
- **验证码 API 对外开放**：
  - 公开接入文档 **`/captcha-api`**（无需登录）：快速开始、端点、5 种题型的响应与 answer 格式、两种接入模式、前端组件说明、可复制的代码示例、错误码与安全建议
  - **模式 A（推荐）**：服务端持有 `keyId + keySecret` 调用 `/captcha/challenge` 与 `/captcha/verify`，前端组件指向自己的代理
  - **模式 B（浏览器直连）**：在验证器编辑页配置「允许的浏览器来源（Origin）」后，前端组件只带 `data-key-id`（不含 keySecret）即可跨域调用；服务端按 Origin 白名单返回 CORS 头，并对 `OPTIONS` 预检放行（默认不允许任何来源）
  - 前端组件 `captcha.js` 新增 `data-key-id` / `data-client-id` 支持；滑块挑战响应统一返回 `type: "slider"`（与 click / icon / rotate / math 一致）
  - 控制台验证器列表新增「API 接入文档」入口并显示允许来源；验证器编辑页新增「允许的浏览器来源（Origin，可选）」；页脚与开发者文档均有入口
  - `/openapi.json` 的验证码端点补充 5 种题型、可选 `keySecret`、`purpose`、CORS 预检与 429 说明
- **限流持久化与共享**：限流计数与登录失败计数写入 Store（`rateLimits` 集合，随数据文件落盘），进程重启不清零，多实例共享同一数据目录时计数一致（`createStoreRateStore`）
- **MFA 密钥加密**：TOTP 密钥以 AES-256-GCM 加密存储（`enc:v1:…`，随机 IV + 认证标签），主密钥由 `MFA_ENCRYPTION_KEY` 注入或自动生成到 `data/.mfa-key`（权限 600）；启动时把历史明文密钥幂等迁移为密文，解密失败的回退行为不影响正常流程
- **恢复码提醒**：账户中心实时显示剩余恢复码数量，剩余 ≤2 个给出提醒、用尽时给出红色警告并引导重新生成
- **会话绑定**：会话记录 UA 指纹（哈希），每次请求校验，UA 不一致（Cookie 被复制/窃取）即作废该会话；可用 `SESSION_BIND_UA=0` 关闭
- **登录验证码按 IP + 账号触发**：同一 NAT / 企业出口下，某个账号失败次数达到阈值不会连累其他账号（失败计数同时按 IP 与 IP+账号两个维度维护，同一账号的验证码挑战只能使用一次）
- **OIDC 认证上下文**：ID Token 写入 `amr`（`["pwd"]` / `["pwd","otp"]` / 含 `recovery-code`）与 `acr`（`urn:aurora-id:acr:password` / `urn:aurora-id:acr:mfa`）；发现文档声明 `acr_values_supported`；授权端点支持 `acr_values=urn:aurora-id:acr:mfa`（未满足时返回 `unmet_authentication_requirements` 或强制重新认证），刷新令牌后 amr/acr 保持不变
- **管理后台（`/admin`，需管理员角色）**：系统概览（用户 / 客户端 / 活跃会话 / 近 7 天登录与失败）、用户管理（搜索、禁用/启用、强制下线、授予/撤销管理员）、客户端管理（含动态注册未认领、禁用/启用）、审计日志检索（按用户 / 客户端 / 事件类型筛选 + 分页）；管理员由 `ADMIN_EMAILS` 环境变量指定，默认演示账户 `alice@aurora.dev`
- **独立后台外观（双主题：经典 OA / 炫彩）**：管理后台使用独立布局（`src/views/layout-admin.html` + `public/admin.css` + `public/admin-vivid.css`）——双行渐变顶栏（品牌行 + 主菜单行）、左侧「功能导航」**拟物化彩色图标**菜单（渐变 + 高光 + 投影）、顶部状态栏、三列卡片面板、OA 风格数据表格；与前台控制台完全解耦，响应式适配到手机宽度
  - **经典主题**（默认）：蓝色渐变顶栏 + 绿色高亮，传统 OA / 客户操作平台风格
  - **炫彩主题**：沿用前台设计语言（白底、Aurora 蓝、16px 圆角卡片、胶囊按钮与徽章、细边框、柔和阴影），用 Aurora 蓝→紫→青渐变做强调——渐变顶栏与白色胶囊页签、白色侧栏 + 蓝色激活项、渐变圆点面板标题、渐变主按钮
  - 顶栏右上角「经典 / 炫彩」一键切换，写入 Cookie（`aurora_admin_theme`，仅 `/admin` 路径），刷新后保持；切回经典不影响前台
- **动态注册客户端可认领（`/apps/claim`）**：RFC 7591 注册的客户端初始无归属，注册方凭 `client_id` + `client_secret` 认领后即可在控制台管理；认领结果写入审计，错误提示统一避免信息泄露
- **登出联合（OIDC Session Management）**：客户端可登记 `backchannel_logout_uri` 与 `frontchannel_logout_uri`；用户登出时服务端向已授权客户端 POST 签名的 `logout_token`（RS256，含 `events`/`aud`/`jti`，失败重试一次并记审计），同时在已退出页用隐藏 iframe 加载 front-channel 地址
- **验证器用量统计**：每次签发挑战、验证通过、验证失败与白名单免验证都会记录（保留 30 天）；列表页展示总览（验证器数量、累计签发、通过/失败、成功率），每个验证器有独立用量页（累计签发/通过/失败/通过率、今日次数、最近 7 天签发与通过趋势 SVG 图、最近 50 条明细）
- **验证码交互与动效**：Cloudflare 风格触发卡片（30px 紧凑态，点击后转圈并轮换"检测浏览器环境 → 检查网络连接 → 准备安全验证"步骤），随后卡片放大展开为滑块拼图；验证通过后收起为绿色"验证通过"卡片；含展开动画、拼图拖起/吸附、接近缺口高亮、成功彩带与脉冲环、失败抖动、刷新旋转等（支持 `prefers-reduced-motion`）
- **测试站点已接入验证码**：<https://test.tokenr.xyz/login> 的本地账号登录已启用滑块验证码；内置 10 张 320×160 风景图随机选用、拼图与缺口同高对齐，缺口与拼图块由服务端裁剪生成；密钥由服务端从 `data/seed.json` 读取并通过 `/captcha/*` 代理，前端不接触 keySecret；测试环境可用 `CAPTCHA_DISABLED=1` 关闭
- **文档与示例**：英文 README、贡献指南、安全策略、CHANGELOG、SPA（纯前端 PKCE）与 CLI 示例

## 快速开始

要求：Node.js ≥ 22（开发验证使用 v24），**无需 npm install**。

```bash
# 1. 准备演示数据（幂等）：演示用户、示例应用 demo-web-app，并写入 data/seed.json
npm run seed

# 2. 启动认证中心（默认 http://localhost:4000）
npm start

# 3. 另开一个终端，启动示例依赖方应用（默认 http://localhost:4100）
npm run demo:rp

# 4.（可选）再开一个终端，启动测试应用（默认 http://localhost:4200）
#    公网部署时 seed.json 的 issuer 是 https://sso.tokenr.xyz；本机联调请显式指定本机认证中心
AURORA_ISSUER=http://localhost:4000 npm run demo:test-app
```

- 认证中心：<http://localhost:4000>
- 开发者控制台：<http://localhost:4000/apps>（用演示账号登录后可见 demo-web-app、test-app）
- 示例应用（OIDC 调试）：<http://localhost:4100> —— 点击"使用 Aurora ID 登录"，首次会看到同意页，授权后展示用户资料、ID Token 声明与验签结果
- **测试应用**：<http://localhost:4200> —— 主页有"登录"入口；登录页上方是本应用账号密码表单，下方"其他登录方式"是 **使用 Aurora ID 登录**；登录后进入控制台，展示**登录时间**与**退出登录**按钮（详见 [examples/test-app/README.md](examples/test-app/README.md)）
  - 本地测试账号：`tester@test.local` / `Test#2026`、`admin@test.local` / `Admin#2026`
- Aurora ID 演示账号：`alice@aurora.dev` / `Aurora#2026`（可在 `/register` 注册新账号）
- 演示客户端密钥见 `data/seed.json`（`demoClient.clientSecret`、`testAppClient.clientSecret`），或首次创建/重置后在控制台查看

```bash
# 运行全部测试（node:test，零依赖）
npm test
```

首次启动若未执行 `npm run seed`，服务端也会自动准备演示数据。数据、密钥与演示凭据都在 `data/` 目录（已 gitignore）。

### 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `4000` | 认证中心端口 |
| `HOST` | `127.0.0.1` | 监听地址 |
| `ISSUER` | `http://localhost:${PORT}` | OIDC `iss`，生产环境应为 HTTPS 对外地址 |
| `DATA_DIR` | `./data` | 数据目录（db.json、signing-keys.json、seed.json） |
| `LOG_LEVEL` | `info` | `debug`/`info`/`warn`/`error`/`silent` |
| `SESSION_TTL_SECONDS` | 30 天 | 登录会话有效期 |
| `AUTH_CODE_TTL_SECONDS` | 300 | 授权码有效期 |
| `ACCESS_TOKEN_TTL_SECONDS` | 3600 | access token 有效期 |
| `ID_TOKEN_TTL_SECONDS` | 3600 | id token 有效期 |
| `REFRESH_TOKEN_TTL_SECONDS` | 30 天 | 刷新令牌有效期（每次刷新轮换并重新计时） |
| `AUTH_REQUEST_TTL_SECONDS` | 600 | 同意页待确认授权请求有效期 |
| `COOKIE_SECURE` | 自动（issuer 为 https 时启用） | 强制 Cookie `Secure` |
| `PUBLIC_RP_URL` | `http://localhost:4100` | 示例 RP 对外基地址；用于把公网回调地址登记进演示客户端与 `seed.json` |
| `PUBLIC_TEST_APP_URL` | `http://localhost:4200` | 测试应用对外基地址；用于把公网回调地址登记进 `test-app` 客户端与 `seed.json` |
| `TRUST_PROXY` | 关闭 | 置 `1` 时位于受信反向代理之后，从 `X-Real-IP` / `X-Forwarded-For` 取客户端 IP（审计与限流用） |
| `LOGIN_MAX_FAILURES` | `15` | 同一 IP 在时间窗内允许的登录失败次数，超过后返回 429 |
| `LOGIN_WINDOW_SECONDS` | `600` | 登录失败计数窗口（秒） |
| `LOGIN_CAPTCHA_MODE` | `always` | 主站登录验证码策略：`always`（始终要求）/ `after_failures`（连续失败后）/ `off`（关闭）；后台「系统设置」可覆盖 |
| `LOGIN_CAPTCHA_AFTER` | `3` | 仅 `after_failures` 模式使用：同一 IP + 账号连续失败达到该次数后要求验证码（≤0 关闭） |
| `ADMIN_EMAILS` | 演示账户 | 逗号分隔的管理员邮箱，可访问 `/admin` 管理后台 |
| `MFA_ENCRYPTION_KEY` | 自动生成 `data/.mfa-key` | MFA 密钥加密主密钥；生产环境建议用环境变量/KMS 注入 |
| `SESSION_BIND_UA` | `1` | 是否将会话绑定到 User-Agent 指纹（置 `0` 关闭） |
| `SMTP_HOST` | 未设置 | SMTP 服务器地址；设置后邮件真实发送，否则写 console 日志 |
| `SMTP_PORT` | `587` | SMTP 端口 |
| `SMTP_SECURE` | `0` | 置 `1` 使用隐式 TLS（如 465） |
| `SMTP_USER` / `SMTP_PASS` | 空 | SMTP 认证账号密码（AUTH LOGIN / PLAIN） |
| `SMTP_FROM` | `Aurora ID <no-reply@localhost>` | 发件人 |
| `SMTP_TLS_REJECT_UNAUTHORIZED` | `1` | 置 `0` 允许自签证书（仅测试环境） |
| `STORAGE_BACKEND` | `json` | 存储后端：`json`（默认，单文件）或 `sqlite`（`node:sqlite`，需 Node 22.5+） |
| `METRICS_TOKEN` | 未设置 | 设置后 `/metrics` 需要 Bearer Token 或 `?token=` |

示例应用（RP）支持：`RP_PORT`（默认 4100）、`RP_HOST`、`RP_BASE_URL`（默认 `http://localhost:4100`）、`AURORA_ISSUER`、`RP_CLIENT_ID`、`RP_CLIENT_SECRET`。

测试应用（test-app）支持：`TEST_APP_PORT`（默认 4200）、`TEST_APP_HOST`、`TEST_APP_BASE_URL`（默认 `http://localhost:4200`）、`AURORA_ISSUER`、`TEST_APP_CLIENT_ID`（默认 `test-app`）、`TEST_APP_CLIENT_SECRET`（缺省读 `data/seed.json` 的 `testAppClient`）、`TEST_APP_SCOPE`（默认 `openid email profile`）。


## PHP + MySQL 版本

仓库中的 [`php/`](php/README.md) 是 **PHP 8.2 + MySQL 8.0** 的独立实现，与 Node 版功能对齐、可单独部署到宝塔 / LNMP / 虚拟主机，不需要 Node.js 运行时。

- 自研 PHP 路由、中间件洋葱、模板引擎（复用同一套 `{{#if}}` / `{{#each}}` 模板）与 MySQL 文档存储（集合表 + JSON 列）
- 账户、TOTP 两步验证、OAuth 2.0 / OIDC（授权码 + PKCE、RS256、JWKS、自省、撤销、刷新轮换、client_credentials、动态注册、acr_values）、5 种验证码及开放 API、管理后台（经典 / 炫彩主题）、审计、`/metrics`、`/openapi.json`
- 一处命令完成建表与初始化：`php scripts/setup.php`；端到端集成测试 35 项：`php tests/integration.php`

```bash
cd php && cp config.example.php config.php && php scripts/setup.php
php -S 127.0.0.1:8095 -t public public/index.php
```

| 登录页（含主站验证码） | 滑块验证码 |
| --- | --- |
| ![PHP 版登录页](docs/screenshots/php-login.png) | ![PHP 版验证码](docs/screenshots/php-captcha.png) |

| 账户中心 | 管理后台（经典 OA 主题） |
| --- | --- |
| ![PHP 版账户中心](docs/screenshots/php-account.png) | ![PHP 版管理后台](docs/screenshots/php-admin.png) |

| 验证码开放 API 文档 |
| --- |
| ![PHP 版验证码 API 文档](docs/screenshots/php-captcha-api.png) |

部署细节见 [`php/README.md`](php/README.md)（Nginx / Apache 伪静态、环境变量、目录结构与安全清单）。

## 容器化部署（Docker / Compose）

项目零第三方依赖，镜像不需要 `npm install`：

```bash
# 单个认证中心
docker build -t aurora-id:local .
docker run --rm -p 4000:4000 -v aurora-data:/app/data aurora-id:local

# 整套（认证中心 + 示例 RP + 测试应用，共享数据卷）
docker compose up -d --build
```

- 数据目录 `/app/data` 已声明为卷（`db.json`、`signing-keys.json`、`seed.json`、`.mfa-key`）
- 环境变量见 `docker-compose.yml`（`ISSUER`、`SMTP_*`、`METRICS_TOKEN`、`STORAGE_BACKEND` 等），可按需用 `.env` 覆盖
- 已实测：`docker build` 成功，容器内 `/healthz`、`/metrics`、`/openapi.json` 均正常响应

## 公网部署与域名绑定

本项目已通过 **Caddy（自动 HTTPS）→ 127.0.0.1:4000 / 4100 / 4200** 的方式对外提供 HTTPS 服务，应用本身只监听回环地址。当前部署使用 Cloudflare 托管的 `tokenr.xyz`（A 记录，DNS only 灰云，指向本机公网 IP `3.140.208.36`；HTTPS 证书由 Caddy 通过 Let's Encrypt 自动签发与续期）：

| 角色 | 公网地址 | 说明 |
| --- | --- | --- |
| 认证中心 | <https://sso.tokenr.xyz> | 登录 / 注册 / 开发者控制台 |
| 示例 RP（OIDC 调试） | <https://app.tokenr.xyz> | ID Token 验签、userinfo、刷新令牌等细节 |
| **测试应用** | <https://test.tokenr.xyz> | 主页 + 本地账号密码登录 + "其他登录方式：Aurora ID 登录" + 控制台（登录时间 / 退出登录） |
| 发现文档 | <https://sso.tokenr.xyz/.well-known/openid-configuration> | — |

**绑定或更换域名**（例如新子域 `sso.你的域名` / `app.你的域名` / `test.你的域名`）：

1. 让域名解析到服务器公网 IP：
   - 若 zone 在 **Cloudflare**：`node deploy/cf-dns.mjs sso.你的域名 app.你的域名 test.你的域名`（读取 `CF_API_TOKEN` 或 `~/.cf_auth`；默认 DNS only 灰云，幂等更新 A 记录）
   - 其他 DNS 服务商（如 `tokenr.cn` 所在的 `freens1/2.jdgslb.com`）：在其面板手工添加 A 记录指向服务器公网 IP，`dig +short sso.你的域名` 确认
2. 在项目根目录执行（需要 sudo，脚本会写 Caddy、systemd 与 `/etc/aurora-id/*.env`，可重复执行；第三个参数为可选的测试应用域名）：

   ```bash
   sudo ./deploy/bind-domain.sh sso.你的域名 app.你的域名 test.你的域名
   ```

3. 脚本会自动更新 `ISSUER`、`PUBLIC_RP_URL`、`PUBLIC_TEST_APP_URL`、示例 RP 的 `RP_BASE_URL`、测试应用的 `TEST_APP_BASE_URL`，登记新的回调地址，安装并重启 `aurora-auth` / `aurora-rp` / `aurora-test-app` 与 Caddy，并探测 HTTPS 可用性。

脚本、Cloudflare DNS 工具、systemd 单元、Caddy 片段、环境变量示例与运维说明见 [`deploy/README.md`](deploy/README.md)。

**运维**：`systemctl status aurora-auth aurora-rp caddy`、`journalctl -u aurora-auth -f`；证书由 Caddy 自动申请与续期；`TRUST_PROXY=1` + Caddy 覆盖写入的 `X-Real-IP` 保证审计与登录限流使用真实客户端 IP。公网暴露时的安全清单见 `deploy/README.md`。

## 目录结构

```
.
├── package.json               # 零依赖；start / seed / demo:rp / test 脚本
├── README.md                  # 项目总览与使用文档
├── LICENSE                    # CC BY-NC-SA 4.0 官方法律文本（中英双语）
├── NOTICE                     # 署名、二改与分发要求摘要
├── THIRD_PARTY_NOTICES.md     # 第三方组件与许可声明（AJ-Captcha Apache-2.0）
├── third_party/AJ-Captcha/    # AJ-Captcha 许可全文与改编说明（验证码外观参考来源）
├── .github/workflows/ci.yml   # GitHub Actions：Node 22 / 24 运行全部测试
├── scripts/set-attribution.sh # 发布前替换署名占位符 YSD-build 与仓库地址
├── src/
│   ├── server.js              # 入口：加载配置、装配应用、启动并打印地址
│   ├── app.js                 # createAuroraApp：中间件、路由、OAuth 端点装配、清理任务
│   ├── config.js              # 配置加载（环境变量 + 覆盖）与默认值
│   ├── seed.js                # 幂等演示数据（用户 / 客户端 / seed.json）
│   ├── maintenance.js         # 过期会话、授权码、令牌、黑名单清理
│   ├── framework/             # ★ 自研主框架 Aurora Web Kit
│   │   ├── index.js           # createApp：中间件链、路由分发、错误处理、安全响应头、listen
│   │   ├── context.js         # Context：query/params/body/cookies/render/json/html/redirect
│   │   ├── router.js          # 路由：静态路径、:param、*、HEAD/OPTIONS、405
│   │   ├── templates.js       # 模板引擎：{{}}、if/each/unless/with、partial、布局、转义
│   │   ├── body.js            # 请求体读取与 JSON / urlencoded 解析、大小限制
│   │   ├── cookies.js         # Cookie 解析与序列化
│   │   ├── static.js          # 静态资源（MIME、ETag、304、路径穿越防护）
│   │   ├── errors.js          # HttpError
│   │   └── logger.js          # 结构化 JSON 行日志
│   ├── crypto/                # 自研密码学辅助（基于 node:crypto）
│   │   ├── keys.js            # RSA 签名密钥生成/加载、JWK 导出
│   │   ├── jwt.js             # JWS/JWT 的 RS256 签名、验签、声明校验
│   │   ├── password.js        # scrypt 密码哈希与策略
│   │   └── tokens.js          # 随机令牌、哈希、常数时间比较
│   ├── store/db.js            # JSON 文档存储（内存 + 原子落盘）
│   ├── auth/                  # 用户、会话、CSRF、同意记录、审计
│   ├── oauth/                 # OAuth 2.0 / OIDC 协议实现
│   │   ├── authorize.js       # 授权端点 + 同意处理（登录/同意/发码）
│   │   ├── token.js           # 令牌端点（授权码、刷新令牌轮换与重放检测）
│   │   ├── tokens.js          # access/id token 签发、家族撤销、jti 黑名单、校验
│   │   ├── clients.js         # 客户端创建、校验、认证（Basic / POST / none）
│   │   ├── pkce.js            # S256 校验
│   │   ├── codes.js           # 一次性授权码
│   │   ├── userinfo.js        # UserInfo
│   │   ├── revoke.js          # 令牌撤销
│   │   ├── discovery.js       # 发现文档与 JWKS
│   │   ├── logout.js          # 站内退出与 RP 发起登出
│   │   └── constants.js / errors.js / params.js
│   ├── routes/                # 页面路由：pages / account / apps / console（概览 / 安全活动）/ docs（完整集成指南）
│   ├── views/                 # 服务端渲染模板（Google 风格 UI）
│   └── util/                  # 时间与格式化
├── public/                    # 静态资源：styles.css / app.js / favicon.svg
├── examples/rp-demo/          # 示例依赖方应用（复用自研框架，PKCE + JWKS 验签；自带 test/ 与 README.md）
├── examples/test-app/         # 测试应用：主页 + 本地账号密码登录 + "其他登录方式：Aurora ID 登录" + 控制台（登录时间/退出登录）
├── deploy/                    # 公网部署：bind-domain.sh、cf-dns.mjs（Cloudflare DNS）、Caddy 片段、systemd 单元、环境变量示例与部署说明
├── scripts/seed.js            # npm run seed
├── docs/screenshots/          # 真实运行界面截图（README 引用）
├── test/                      # node:test 测试套件（framework / oauth / pages / e2e + helpers）
└── data/                      # 运行期数据（自动创建，gitignore）
```

## 自研主框架 Aurora Web Kit

框架位于 `src/framework/`，只依赖 `node:http`、`node:fs`、`node:path`、`node:crypto`，不引入 Express/Koa 等任何第三方 Web 库。

```js
import { createApp } from './src/framework/index.js';

const app = createApp({ viewsDir: 'src/views' });

app.use(async (ctx, next) => {      // 中间件：洋葱模型，可 await next()
  ctx.state.start = Date.now();
  await next();
});

app.get('/hello/:name', async (ctx) => {
  ctx.json({ hello: ctx.params.name, q: ctx.query.get('q') });
});

app.post('/echo', async (ctx) => {
  const body = await ctx.body();    // JSON 或表单解析，超限抛 413
  ctx.render('echo', { body });     // 模板渲染 + 布局（layout.html 中 {{{body}}}）
});

const server = await app.listen(4000, '127.0.0.1');
```

**Context（`ctx`）能力**

| 成员 | 说明 |
| --- | --- |
| `ctx.method / ctx.path / ctx.query / ctx.params / ctx.state / ctx.ip` | 请求信息；`query` 为 `URLSearchParams` |
| `ctx.body()` | 读取并解析请求体（`application/json` / `application/x-www-form-urlencoded`，默认上限 64KB，重复键变数组） |
| `ctx.cookies.get / set / clear` | Cookie 读写（`HttpOnly`、`SameSite`、`Secure`、`Max-Age`） |
| `ctx.json / html / text / empty / redirect` | 响应辅助；默认 `Cache-Control: no-store`（可预先 `ctx.set` 覆盖） |
| `ctx.render(view, data, { layout, status })` | 模板渲染 |
| `ctx.header(name) / ctx.set(name, value) / ctx.params` | 头与路由参数 |
| `ctx.locals / ctx.renderPage` | Aurora 应用层注入的页面公共变量与渲染辅助 |

**路由**：支持静态路径、`:param`（自动 `decodeURIComponent`）、`*` 通配、末尾斜杠与重复斜杠归一化；按注册顺序匹配；自动处理 `HEAD`（复用 GET，无响应体）与 `OPTIONS`（204 + Allow）；路径命中但方法不符返回 405 + `Allow` 头；未知路径 404。

**中间件**：`app.use(async (ctx, next) => { ... await next(); ... })`，支持后置逻辑；同一中间件多次调用 `next()` 会抛错；未捕获错误由统一的错误处理层转换为 HTML 错误页或 JSON（`ctx.path` 属于 API 命名空间时）。

**模板引擎**（`templates.js`，零依赖）：
- `{{ expr }}` 自动 HTML 转义，`{{{ expr }}}` 原样输出
- `{{#if cond}}…{{else if cond}}…{{else}}…{{/if}}`、`{{#unless cond}}…{{/unless}}`
- `{{#each list}}…{{else}}…{{/each}}`：循环内 `{{this}}`、`{{field}}`、`{{@index}}`、`{{@key}}`、`{{@first}}`、`{{@last}}`、`{{../parent.field}}`；对象也可遍历
- `{{#with obj}}…{{/with}}`、`{{> partialName}}`（partial 位于 `views/partials/`）、`{{! 注释 }}`
- 表达式仅支持路径访问（`user.name`、`list.length`）与字面量（`true`、`false`、数字、引号字符串），**不执行任意 JS**，从根源上避免模板注入
- 支持布局（默认 `layout.html`）与按文件 mtime 的编译缓存；未闭合/不匹配的标签在编译期抛出 `TemplateError`

**静态资源**：`app.static('/assets', publicDir)`，提供 MIME 映射、`ETag` / `If-None-Match` 304、`Cache-Control`，并防护目录穿越。

**统一安全响应头**：`Content-Security-Policy`（`default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'` 等）、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`。其中 `form-action` 在普通页面为 `'self'`；在**登录 / 注册 / 同意页**为 `'self' http: https:`——因为浏览器会校验表单提交后整条 303/302 重定向链，而这些页面提交成功后会跳到授权端点并最终跳回客户端已注册的外部回调地址，若仍限制为 `'self'` 会被浏览器拦截（表现为点击按钮后页面无变化、刷新后才看到新状态）。测试应用的主页/控制台（含退出登录表单，Aurora 会话下会跳转认证中心 `/logout`）同理放宽 `form-action`，登录页与其余页面保持 `'self'`。

**错误模型**：处理器抛出 `HttpError(status, message, { code })`；校验失败返回 4xx + 可读中文信息，未预期错误返回 500 并写入结构化日志。

## OAuth 授权码 + PKCE 流程（时序）

```
资源所有者       用户代理（浏览器）          Aurora ID（认证中心）             客户端应用（RP）
    │                  │                            │                              │
    │                  │  1. 访问 /login 或受保护页   │                              │
    │                  │                            │                              │
    │                  │  2. GET /oauth2/auth?client_id&redirect_uri&scope&state&nonce&code_challenge&code_challenge_method=S256
    │                  ├───────────────────────────▶│ 校验 client_id / redirect_uri / scope / PKCE
    │                  │◀── 302 /login?continue=… ───┤ 未登录
    │                  │  3. 输入邮箱密码（POST /login，CSRF 校验）
    │                  ├───────────────────────────▶│ 校验密码 → 创建会话 → 303 回授权端点
    │                  │◀── 200 同意页（request_id） ─┤ 需要同意时创建 authRequest
    │                  │  4. 点击"允许"（POST /oauth2/consent）
    │                  ├───────────────────────────▶│ 记录同意 → 签发一次性授权码
    │                  │◀── 302 redirect_uri?code=…&state=…&iss=… ─┤
    │                  │                            │                              │
    │                  │  5. 浏览器跳回 RP 回调地址（携带 code 与 state）                │
    │                  ├───────────────────────────────────────────────────────────▶│
    │                  │                            │  6. POST /oauth2/token      │
    │                  │                            │     grant_type=authorization_code
    │                  │                            │     code + redirect_uri + code_verifier
    │                  │                            │     + client 认证（Basic 或 body）
    │                  │                            │◀─────────────────────────────┤
    │                  │                            │ 校验 code（一次、未过期、归属）、redirect_uri、
    │                  │                            │ PKCE(S256(verifier)==challenge) → 签发令牌
    │                  │                            │─────────────────────────────▶│
    │                  │                            │  { access_token, id_token,   │
    │                  │                            │    refresh_token?, expires_in, scope }
    │                  │                            │  7. GET /oauth2/userinfo     │
    │                  │                            │     Authorization: Bearer …  │
    │                  │                            │◀── 8. 验证 RS256 + jti 黑名单 ─┤
    │                  │                            │──▶ { sub, email, name, … }   │
    │                  │                            │  9. 用户再次访问其他接入应用：会话仍有效 →
    │                  │                            │     直接发码 / 仅首次需要同意（SSO）
```

### 关键安全设计

| 主题 | 实现 |
| --- | --- |
| 授权码 | 32 字节随机值，库中仅存 SHA-256；5 分钟过期；一次性使用；绑定 client、redirect_uri、PKCE 与用户；兑换后立即标记已用，重复使用返回 `invalid_grant` |
| PKCE | 仅 S256（显式要求 `code_challenge_method=S256`）；verifier 格式校验（43–128 字符）；常数时间比对；公共客户端强制 PKCE |
| 客户端密钥 | `aurora_secret_` + 32 字节随机；仅存 SHA-256；常数时间比对；支持 Basic / POST 认证；Basic 凭证按 RFC 6749 做 URL 解码 |
| 刷新令牌 | 高熵随机值，仅存 SHA-256；绑定 client / user / scope / grant 家族；**每次刷新轮换**；旧令牌被重放时撤销整个家族（refresh + 关联 access token 的 jti 进入黑名单） |
| ID Token | RS256（2048 位 RSA，密钥持久化于 `data/signing-keys.json`，权限 0600）；`kid` 对应 JWKS；`token_use` 区分 access / id token |
| Access Token | JWT 自校验 + `jti` 黑名单，可被 `/oauth2/revoke` 或家族撤销即时失效 |
| 会话 | 256 位随机 session id 存服务端；Cookie `HttpOnly`、`SameSite=Lax`、HTTPS 下 `Secure`；登录成功换发（会话固定防护）；退出删除记录 |
| CSRF | 双提交 Cookie：`aurora_csrf`（HttpOnly）+ 表单隐藏字段 `_csrf`，常数时间比对；所有状态变更 POST 均校验 |
| 开放重定向 | `continue` 仅接受以单个 `/` 开头的站内路径；`post_logout_redirect_uri` 必须精确匹配客户端注册值 |
| 同意与授权 | 每次授权校验 scope ⊆ 客户端允许值；同意按 (user, client, scope) 记录；`prompt` 支持 none/login/consent/select_account；待确认请求存服务端并绑定用户、10 分钟过期、一次性 |
| 点击劫持 / XSS | 全站 `X-Frame-Options: DENY`、`frame-ancestors 'none'`；CSP 禁止内联脚本/样式；模板默认转义；URL 输出经编码 |
| 枚举与暴力破解 | 登录失败统一提示；未知邮箱也执行等耗时 scrypt 校验；失败审计记录。生产化建议增加速率限制 / 账户锁定 |
| 数据落库 | 写操作原子化（临时文件 + rename，0600）；密钥/数据库/session 类数据不入库明文令牌；审计日志保留最近 2000 条 |
| 日志 | 结构化 JSON 行日志（请求方法、路径、状态码、耗时、IP、requestId）；不记录密码、令牌、授权码 |

## 示例应用（examples/rp-demo）

`examples/rp-demo` 是一个独立运行的依赖方（RP）应用，**复用同一个自研框架**，用于演示标准接入方式：

- `GET /login`：生成 `state`、`nonce`、PKCE `code_verifier`（cookie 绑定交易），302 跳转到授权端点
- `GET /callback`：校验 `state` 与一次性 pending 事务；服务端调用令牌端点（`client_secret_basic` + `code_verifier`）；通过发现文档的 `jwks_uri` 获取 JWKS 并验证 ID Token 的 RS256 签名与 `iss/aud/exp/nonce`；调用 userinfo；建立 RP 自己的内存会话
- `GET /`：展示授权结果、ID Token 声明、验签结果与 userinfo
- `GET /logout`：清除 RP 会话后跳转认证中心 `/logout`，演示 RP 发起的统一登出

启动：`npm run demo:rp`（默认监听 `http://localhost:4100`，需认证中心运行在 4000 且 `data/seed.json` 存在）。RP 会话存于内存，重启即失效。修改 `RP_PORT` 时，需要在控制台为 `demo-web-app` 增加对应回调地址（默认只注册了 `http://localhost:4100/callback`）。

## 测试

```bash
npm test
```

另有示例 RP 自带测试与真实环境联调脚本：

```bash
npm run test:rp                                              # RP 的 12 项流程测试（mock AS + 真实 RP 子进程）
# 测试应用端到端测试已包含在 npm test 中（test/test-app.test.js）
node examples/rp-demo/test/live-check.mjs                    # 对运行中的 4000 + 4100 做真实联调（57 项检查）
```

主测试套件基于 Node 内置的 `node:test` 与 `node:assert/strict`，零依赖，**264 项用例全部通过**（约 17 秒），覆盖三十五层：

- `test/framework.test.js`（38 项）：路由/参数/405/HEAD/OPTIONS、原始路径归一化（含 `//` 开头路径）、请求体解析与限制、Cookie、模板引擎（转义、if/each/partial/布局与错误模板）、中间件、静态资源与路径穿越、统一错误处理
- `test/oauth.test.js`（46 项）：发现文档、JWKS、授权码 + PKCE 完整流程、ID Token 验签与声明、userinfo scope 过滤、授权端点与令牌端点的错误场景、授权码重放/过期/错配、客户端认证、刷新轮换与重放检测、撤销、prompt 行为、同意流程与登出、短 TTL 真实过期
- `test/pages.test.js`（23 项）：注册/登录/CSRF/会话固定防护/开放重定向防护、账户中心撤销授权、开发者控制台（创建、secret 一次性展示、编辑、重置密钥、删除、越权 404）、审计记录
- `test/e2e.test.js`（4 项）：启动认证服务器 + 真实示例 RP 子进程（动态端口），用 Cookie Jar 走完整 SSO 流程（免登录/免同意）、单点登出与登出后 `login_required`
- `test/test-app.test.js`（3 项）：启动认证服务器 + 真实测试应用子进程（动态端口），验证主页登录入口、登录页双入口（本地账号密码 + Aurora ID）、本地登录成功/失败与控制台登录时间/退出、Aurora ID 同意→回调验签→控制台、SSO 免登录与单点登出
- `test/console.test.js`（7 项）：控制台侧边栏在五个页面显示、导航高亮正确、概览统计与协议端点、安全活动时间线与会话、开发者文档、未登录跳转、首页/登录页不显示侧边栏
- `test/tiers.test.js`（11 项）：四梯队新增能力（一次性令牌、密钥宽限期、DCR、防枚举、client_credentials、令牌自省、JWKS 轮换、限流、CORS、审计导出、SQLite 后端）
- `test/captcha.test.js`（12 项）：滑块验证码服务（配额、单客户端绑定、图片 URL 校验、IP 黑白名单、挑战签发与一次性校验、密钥轮换、管理页、公共 API、前端静态资源、用量统计与用量页、服务端裁剪模式不返回坐标）
- `test/mfa.test.js`（7 项）：TOTP 算法（RFC 6238 测试向量与 ±1 时间窗）、恢复码只存哈希且一次性、设置向导、两步验证登录、恢复码登录、关闭 / 重新生成恢复码需密码、连续失败 5 次锁定
- `test/login-captcha.test.js`（3 项）：主站登录连续失败后出现验证码、验证通过才建立会话且挑战一次性、开发者文档验证码章节、敏感表单限流
- `test/acr.test.js`（6 项）：amr/acr 声明、密码与 MFA 登录的认证上下文、刷新后保持、`acr_values=urn:aurora-id:acr:mfa` 的四种场景与 `unmet_authentication_requirements`
- `test/admin.test.js`（5 项）：非管理员 403、概览/用户/客户端/审计页、禁用/启用/强制下线/角色切换（不可操作自己）、客户端禁用、审计类型筛选
- `test/dcr-claim.test.js`（3 项）：动态注册返回认领地址与来源标记、认领流程（未登录跳转 / 错误密钥 / 成功绑定 / 不可重复认领）、控制台创建来源为 console
- `test/logout-notify.test.js`（5 项）：logout_token 规范结构、GET/POST 登出触发 Back-Channel 通知与 Front-Channel iframe、通知失败不影响登出并记审计、客户端登记登出地址
- `test/hardening.test.js`（8 项）：AES-256-GCM 密钥加密（随机 IV / 错误密钥失败 / 明文直通）、主密钥文件权限、历史明文 MFA 密钥幂等迁移、恢复码偏低/耗尽提示、限流持久化重启后生效、内存限流、登录验证码按 IP+账号隔离、会话 UA 绑定
- `test/smtp.test.js`（6 项）：无认证 SMTP 全流程与邮件编码、AUTH LOGIN、拒绝收件人抛错、MIME 构造、配置 SMTP_HOST 后应用改用 SMTP 邮件器、默认 console 邮件器
- `test/i18n.test.js`（4 项）：默认中文、切换英文（Cookie、核心页面、切回中文）、后台随语言切换、next 防开放重定向与未知语言回退
- `test/qrcode.test.js`（5 项）：QR 矩阵结构与定位图案、版本随长度增长与超长报错、SVG/data URL 输出、输出稳定、MFA 设置页二维码与手动密钥
- `test/captcha-click.test.js`（5 项）：文字点选签发（3 个目标字符 + 干扰字符、随机顺序、无滑块坐标、字符不重叠、随机样式）、顺序与位置校验、数量不足或非数组失败、公共服务 API、默认题型仍为滑块
- `test/metrics.test.js`（3 项）：Prometheus 文本格式与核心指标、用户数随数据变化、METRICS_TOKEN 鉴权（Bearer 与 ?token=）
- `test/openapi.test.js`（3 项）：合法 OpenAPI 3.0 文档、覆盖核心 OIDC/OAuth 与验证码端点、发现文档端点与 OpenAPI 一致
- `test/docker.test.js`（3 项）：Dockerfile 结构、compose 服务与数据卷、.dockerignore
- `test/sqlite.test.js`（3 项）：SqliteStore 同 API 增删改查、SQLite 后端启动与重启后数据仍在、SQLite 下会话与限流可用
- `test/isolation.test.js`（4 项）：独立数据目录与 Store、限流计数不串、验证器配额不串、withAurora 自动清理
- `test/register-captcha.test.js`（3 项）：注册页验证码组件、缺少或错误答案不创建用户、完成验证码后注册成功且挑战一次性
- `test/admin-export.test.js`（4 项）：管理员导出全量审计 CSV、按类型筛选导出、非管理员与未登录拒绝、导出链接带筛选
- `test/new-device.test.js`（3 项）：首次与同设备不提醒、换设备触发审计与邮件、邮件失败不影响登录、会话列表显示设备
- `test/require-mfa.test.js`（4 项）：默认不强制、开启后未开 MFA 用户被引导、完成设置后恢复、关闭后恢复且非管理员 403
- `test/account-delete.test.js`（3 项）：导出个人数据（不含敏感字段）、密码/确认校验与级联删除、未登录拒绝
- `test/webauthn.test.js`（5 项）：CBOR 解码、注册验证、登录签名验证（篡改失败）、DER→P1363 与 COSE 解析、authData 解析
- `test/passkey-flow.test.js`（3 项）：注册与凭据入库、登录与会话建立（错误签名失败 / 未注册邮箱 404）、删除后无法登录
- `test/system-captcha.test.js`（5 项）：默认策略 `always`（登录页展示验证码、未完成不能登录、完成后可登录）、设置页切换 `after_failures` 并恢复、主站题型切为文字点选后按序点击通过、系统验证器沿用设置且不占用户配额、`off` 策略不展示验证码
- `test/captcha-types.test.js`（5 项）：5 种题型设置归一化、旋转验证（随机角度 / 转正通过 / 偏差失败 / 一次性）、算术验证（算式格式 / 不泄露答案 / 正确与错误）、图标点选（3 目标 + 干扰 / 按序通过）、主站系统验证器切换新题型
- `test/captcha-api.test.js`（8 项）：公开文档页 `/captcha-api`（无需登录、含端点 / 5 种题型 / 接入模式 / 示例）、`allowedOrigins` 归一化、验证器表单来源字段与保存、服务端模式、浏览器直连（keyId + 白名单 Origin，无 keySecret）与 CORS 头、非白名单 Origin 拒绝且预检不放行、未配置来源时直连拒绝、直连 verify 缺少 keyId 拒绝

测试全部使用临时数据目录与随机端口，不污染 `data/` 也不占用 4000/4100。

## 生产化建议（超出本次演示范围）

- 通过 HTTPS 反向代理对外提供服务，并设置 `ISSUER=https://…`、`COOKIE_SECURE=1`（issuer 为 https 时自动启用 Secure Cookie）
- 将 `src/store/db.js` 替换为 PostgreSQL / SQLite 等持久化存储（业务层已通过 `Store` 方法隔离）
- 使用 HSM / KMS 托管签名密钥，并实现 `kid` 多密钥轮换与 JWKS 平滑过渡
- 邮箱验证、找回密码、多因素认证（TOTP / WebAuthn）、登录速率限制与验证码
- 更细粒度的同意管理（按 scope 单项授权、历史记录）、动态客户端注册（RFC 7591）、令牌自省（RFC 7662）
- 前端单页应用用的 CORS 支持、Back-Channel Logout / Front-Channel Logout 通知接入方
- 审计日志外送与告警、指标监控（`/healthz` 可供探活）

## 开源许可与署名要求

本项目采用国际公认的 **[CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/deed.zh-hans)**（Creative Commons 署名—非商业性使用—相同方式共享 4.0 国际）协议发布，原始仓库：<https://github.com/YSD-build/aurora-id>。

- 官方许可页面（中文）：<https://creativecommons.org/licenses/by-nc-sa/4.0/deed.zh-hans>
- 官方许可页面（英文）：<https://creativecommons.org/licenses/by-nc-sa/4.0/>
- SPDX 标识符：`CC BY-NC-SA-4.0`
- 官方法律文本（中英双语）见 [LICENSE](LICENSE)，署名与二改要求摘要见 [NOTICE](NOTICE)

### CC BY-NC-SA 4.0 的三个条件

| 条件 | 含义 | 本项目中的要求 |
| --- | --- | --- |
| **BY 署名** | 必须给出适当署名、链接许可证、标明修改 | 保留 `LICENSE`、`NOTICE` 与版权声明；在 README 与页面页脚标明原作者 **YSD-build** 与原始仓库 <https://github.com/YSD-build/aurora-id>；修改后须说明修改内容；不得暗示原作者为你的衍生作品背书 |
| **NC 非商业** | 不得用于商业目的或金钱报酬 | 不得出售、订阅、付费墙、广告变现，不得作为收费产品/服务（含收费部署、定制、培训、咨询）的组成部分；企业/组织在经营活动中使用须事先取得权利人书面授权 |
| **SA 相同方式共享** | 衍生作品须使用相同协议 | 分发修改后的版本时必须继续适用 CC BY-NC-SA 4.0，并附带 `LICENSE` 与 `NOTICE` |

### 你可以

- 下载、阅读、运行本项目，用于个人学习、研究、教学、技术交流与评估
- 复制、修改、二次开发，或作为非商业项目的基础（如作品集、课程作业、技术分享）
- 在非商业前提下分发原版或修改后的版本（需遵守上述 BY / NC / SA 条件）

### 你不可以

- 将本项目或其衍生作品用于任何商业目的、收费或变现
- 删除、隐藏或篡改原作者署名、版权声明与仓库链接
- 以原作者名义宣传、背书你的衍生作品或服务

> 需要商业授权或其它合作，请先联系权利人。
>
> **关于“开源”的说明**：CC BY-NC-SA 4.0 是 Creative Commons 发布的国际公共许可协议，被 GitHub、SPDX 等广泛识别；由于包含“非商业（NC）”限制，它**不属于 OSI 定义的开源许可**，GitHub 会将其标注为“Other license”。代码全部公开，欢迎学习参考。

### 第三方组件

滑块验证码组件的外形布局与交互设计参考并改编自 **[AJ-Captcha](https://github.com/anji-plus/captcha)**（Apache License 2.0，Copyright © 2018 anji-plus），已用原生 JS/CSS 重写并适配 Aurora ID 品牌风格、增加动画。原项目版权与许可声明予以保留：

- 许可全文：[third_party/AJ-Captcha/LICENSE](third_party/AJ-Captcha/LICENSE)
- 改编与修改说明：[third_party/AJ-Captcha/NOTICE.md](third_party/AJ-Captcha/NOTICE.md)
- 汇总清单：[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)

> 改编后的验证码前端文件（`public/captcha.js`、`public/captcha.css` 及 `examples/test-app/public/` 副本）同时受 Apache-2.0 约束；项目其余原创部分仍按 CC BY-NC-SA 4.0 发布。

### 署名位置

- 仓库根目录的 `LICENSE`、`NOTICE`、`README.md`
- 页面页脚（Aurora ID 主站、示例应用、测试应用）都会渲染“原作者 / 原始仓库 / CC BY-NC-SA 4.0”信息，由 `src/config.js` 的 `author` 与 `repoUrl` 控制（可用环境变量 `AUTHOR_NAME` / `REPO_URL` 覆盖）
- 如需改成你自己的署名，可运行脚本替换（当前仓库已署名为 YSD-build）：

```bash
./scripts/set-attribution.sh <你的GitHub用户名> [仓库名，默认 aurora-id]
```

脚本会把 `LICENSE`、`NOTICE`、`README.md`、`package.json`、`src/config.js`、示例应用中的作者名与仓库地址替换为你的 GitHub 用户名与仓库名。

### 发布到 GitHub

仓库已发布在 <https://github.com/YSD-build/aurora-id>；如需发布到你自己的账号：

```bash
# 1. 替换署名（可选）
./scripts/set-attribution.sh <你的GitHub用户名>

# 2. 配置提交身份并提交
git config user.name "<你的名字>"
git config user.email "<你的邮箱>"
git add -A && git commit -m "chore: update attribution"

# 3. 推送到你自己的空仓库
git remote set-url origin git@github.com:<你的GitHub用户名>/aurora-id.git
git push -u origin main
```

仓库已包含 GitHub Actions CI（`.github/workflows/ci.yml`），推送后会自动在 Node 22 / 24 上运行 `npm test` 与 `npm run test:rp`。

> 提醒：`data/` 目录（含签名私钥 `signing-keys.json`、客户端密钥 `seed.json`、数据库 `db.json`）已被 `.gitignore` 忽略，请勿提交；`deploy/aurora.env.example` 仅含示例变量，不含任何真实凭据。
