# Aurora ID — PHP + MySQL 版

Aurora ID 的 **PHP + MySQL 独立实现**，与仓库根目录的 Node.js 版本功能对齐、可单独部署，适合宝塔面板 / LNMP / 虚拟主机等 PHP 托管环境。

- 运行环境：**PHP 8.2+**（需要 pdo_mysql、openssl、gd、mbstring、json） + **MySQL 8.0+ / MariaDB 10.5+**
- 零框架依赖：自研路由、中间件、模板引擎（兼容主站同一套 `{{#if}}` / `{{#each}}` 模板）
- 前端资源与 Node 版共用同一套 CSS / JS（Google 风格 + 经典 OA / 炫彩双主题后台）

## 功能

| 模块 | 说明 |
| --- | --- |
| 账户 | 注册、登录、找回密码、邮箱验证、账户中心、个人数据导出、账户删除 |
| 两步验证 | TOTP（含二维码）、8 个一次性恢复码、登录两步校验、强制 MFA 策略 |
| OAuth 2.0 / OIDC | 授权码 + PKCE(S256)、RS256 ID Token、JWKS、UserInfo、自省、撤销、刷新令牌轮换与重放检测、client_credentials、动态注册（RFC 7591）、select_account、acr_values |
| 登出联合 | RP-Initiated Logout、post_logout_redirect_uri 校验 |
| 验证码 | 5 种题型（滑块拼图 / 文字点选 / 图标点选 / 旋转验证 / 算术验证）、多租户验证器、白名单/黑名单、允许的浏览器来源（CORS）、公开开放 API 与 `/captcha-api` 文档页 |
| 管理后台 | 系统概览、用户管理、客户端管理、审计检索与导出、系统设置（强制 MFA / 登录验证码策略与题型） |
| 其它 | 审计日志、`/metrics`（Prometheus）、`/openapi.json`、`/healthz`、中英文界面切换 |

> 与 Node 版的差异：PHP 版密码哈希使用 `password_hash`（bcrypt），邮件发送写入 `data/mail.log`（可替换为 SMTP）；对话式的 WebAuthn/Passkey 与 SMTP 发送器暂未移植。

## 快速开始

```bash
cd php

# 1) 配置数据库（复制示例后按需修改，或用环境变量 DB_HOST/DB_USER/... 覆盖）
cp config.example.php config.php

# 2) 建库建表 + 创建演示账户 / 客户端 / 验证器（幂等，可重复执行）
php scripts/setup.php            # 加 --reset 可重置演示账户密码

# 3) 启动（开发）
php -S 127.0.0.1:8095 -t public public/index.php
```

打开 <http://localhost:8095>，使用 `alice@aurora.dev` / `Aurora#2026` 登录（首次启动会生成主站登录验证码，默认「始终要求」）。

演示客户端与验证器密钥写入 `data/seed.json`（权限 600）：

```json
{
  "demoClient":     { "clientId": "demo-web-app", "clientSecret": "aurora_secret_..." },
  "testAppClient":  { "clientId": "test-app",      "clientSecret": "aurora_secret_..." },
  "testAppCaptcha": { "keyId": "cvk_...",          "keySecret": "cvs_..." }
}
```

## 生产部署（宝塔 / LNMP）

1. 站点根目录指向 `php/public`，PHP 8.2+，MySQL 8.0+，开启 `pdo_mysql`、`openssl`、`gd`、`mbstring`。
2. Nginx 伪静态（把请求统一交给 `index.php`）：

```nginx
location / {
    try_files $uri $uri/ /index.php?$query_string;
}
```

   Apache 用户：`public/.htaccess` 已内置 `RewriteRule .* index.php [L]`。
3. 复制 `config.php`，设置 `app.issuer` 为对外 HTTPS 地址、`db` 为正式库、`security.cookie_secure=true`。
4. 执行 `php scripts/setup.php` 初始化，随后删除或改密演示账户，并用 `ADMIN_EMAILS` 指定管理员。
5. 关键目录权限：`data/` 需 Web 用户可写（存 signing-keys、seed、MFA 主密钥、mail.log），并确保不可被公网访问（站点根目录在 `public`，天然隔离）。

### 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASS` | 127.0.0.1 / 3306 / aurora_php / aurora | 数据库连接 |
| `ISSUER` | `http://localhost:8095` | OIDC `iss`，生产必须为 HTTPS 对外地址 |
| `ADMIN_EMAILS` | `alice@aurora.dev` | 管理员邮箱（逗号分隔） |
| `LOGIN_CAPTCHA_MODE` | `always` | `always` / `after_failures` / `off`（后台「系统设置」可覆盖） |
| `LOGIN_CAPTCHA_AFTER` | `3` | `after_failures` 模式的阈值 |
| `SESSION_TTL_SECONDS` | 30 天 | 会话有效期 |
| `MFA_ENCRYPTION_KEY` | 自动生成 `data/.mfa-key` | MFA 密钥 AES-256-GCM 主密钥 |
| `METRICS_TOKEN` | 空 | 设置后 `/metrics` 需 Bearer Token |
| `CORS_ORIGINS` | 空 | 额外允许的跨域来源（验证码开放 API 亦可用「允许的浏览器来源」单独配置） |
| `TRUST_PROXY` | 关闭 | 置 1 时从 `X-Real-IP` / `X-Forwarded-For` 取客户端 IP |
| `COOKIE_SECURE` | 关闭 | 生产置 1 |
| `APP_DEBUG` | 关闭 | 置 1 时错误页显示异常信息 |

## 目录结构

```
php/
├── public/                # Web 根目录（index.php + assets/ 静态资源）
│   ├── index.php          # 前端控制器：中间件、路由挂载
│   └── assets/            # styles.css / captcha.js / admin.css 等（与 Node 版共用）
├── src/
│   ├── bootstrap.php      # 配置加载、公共辅助（时间、i18n、页面渲染）
│   ├── Store.php          # MySQL 文档存储（集合表 + JSON 列）
│   ├── Crypto.php         # 密码、AES-256-GCM、TOTP、JWT、密钥环、PKCE
│   ├── Template.php       # 自研模板引擎（if/unless/each/with/partial）
│   ├── Context.php        # Context / Router / App（中间件洋葱）
│   ├── Auth.php           # 用户、会话、CSRF、设置、审计、限流
│   ├── OAuth.php          # 客户端、授权码、令牌、同意、撤销
│   ├── Captcha.php        # 5 种题型签发/校验、GD 图片、用量统计
│   ├── i18n.php           # 中英文界面词典
│   ├── Maintenance.php    # 过期数据清理、邮件输出
│   ├── QR.php             # 二维码（chillerlan/php-qrcode）
│   └── routes/            # pages / apps / oauth / captcha / admin / misc
├── views/                 # 35 个模板（与 Node 版一致）
├── sql/schema.sql         # 数据库结构（20+ 张表）
├── scripts/setup.php      # 安装初始化
└── tests/integration.php  # 端到端集成测试（35 项）
```

## 测试

```bash
# 先启动开发服务器（见「快速开始」），再运行：
php tests/integration.php                 # 默认 http://localhost:8095
php tests/integration.php https://sso.example.com
```

覆盖：基础页面与发现文档、JWKS、主站验证码登录、控制台与后台页面、OAuth 授权码 + PKCE 全流程（同意页 → 换取令牌 → ID Token 验签 → UserInfo → 授权码一次性 → 刷新轮换 → 自省 → 撤销）、验证码开放 API（image 模式、一次性消费、错误密钥）、浏览器直连与 CORS 预检。

另外提供 `scripts/smoke.sh` 做一轮更轻量的 HTTP 冒烟检查。

## 安全说明

- 所有密钥（MFA 主密钥、签名私钥、客户端 secret）都只保存在服务端；`data/` 需 600/700 权限且不在 Web 根目录下。
- CSRF 采用双提交 Cookie；会话可选绑定 UA 指纹；登录失败按 IP 与 IP+账号双维度限流。
- 验证码 API 支持两种模式：服务端 `keyId + keySecret`，或浏览器直连（只暴露 `keyId` + `Origin` 白名单 + CORS）。
- 生产环境请务必：`APP_DEBUG=0`、`COOKIE_SECURE=1`、`TRUST_PROXY=1`（在反向代理后）、修改演示账户密码、配置 `METRICS_TOKEN`。

## 许可

与主仓库一致：[CC BY-NC-SA 4.0](../LICENSE)（禁止商用）。二次修改与分发须保留原作者（YSD-build）与原始仓库地址。
