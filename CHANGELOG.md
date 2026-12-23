# Changelog

All notable changes to this project will be documented in this file. Format based on Keep a Changelog.

## [1.1.0] - 2026-12-20

### Added (梯队 1-4)
- 账户体系：邮箱验证、找回密码、会话撤销与退出所有设备、客户端密钥宽限期、RFC 7591 动态客户端注册
- OAuth 协议：RFC 7662 令牌自省、client_credentials、JWKS 多密钥轮换、select_account 账户选择页
- 工程化：通用限流中间件、审计 CSV 导出、SQLite 后端示例、CORS 中间件
- 文档与示例：英文 README、贡献/安全文档、SPA 与 CLI 示例
- 测试：132 项自动化测试（新增 11 项四梯队覆盖）

## [1.15.0] - 2026-12-24

### Added（验证码 API 对外开放）
- **公开接入文档 `/captcha-api`**（无需登录）：快速开始、端点、5 种题型的响应字段与 `answer` 格式、两种接入模式、前端组件说明、可复制的服务端 / 浏览器直连 / 登录二次校验示例、错误码与限制 / 安全建议（含 CSP `connect-src` 提示）
- **浏览器直连模式（模式 B）**：验证器新增 `allowedOrigins` 设置；配置后前端组件可只带 `keyId`（不带 `keySecret`）跨域调用 challenge / verify。服务端按 Origin 白名单鉴权并返回 CORS 头，`OPTIONS` 预检仅在 Origin 命中任意验证器白名单（或全局 `CORS_ORIGINS`）时放行；未配置来源时直连请求返回 `invalid_key`
- **服务端模式（模式 A）** 继续使用 `keyId + keySecret`；两种模式均支持 5 种题型
- **前端组件**：`captcha.js` 支持 `data-key-id` / `data-client-id`（自动在 challenge 查询串与 verify 请求体附带 keyId）；`examples/test-app` 副本同步
- **控制台**：验证器列表新增「API 接入文档」入口与允许来源展示；验证器创建 / 编辑页新增「允许的浏览器来源（Origin，可选）」字段
- **入口与文档**：页脚新增「验证码 API」「开发者文档」链接；`/docs` 的验证码章节更新为 5 种题型并链接到 `/captcha-api`；`/openapi.json` 补充验证码端点 5 种题型、可选 keySecret、purpose、CORS 预检与 429 说明
- **统一响应**：滑块挑战响应增加 `type: "slider"`；验证码 API 的 `targetX` 仅对滑块题型返回
- 测试：264 项（新增 `test/captcha-api.test.js` 8 项）；真实浏览器验证公开文档页、跨域 challenge / verify（Origin 白名单）与验证器来源配置

## [1.14.0] - 2026-12-24

### Added（更多验证方式：5 种题型）
- **旋转验证（rotate）**：圆形图片随机旋转 45–315°，用户拖动滑块把图片转正；服务端按「初始角度 + 旋转角度 ≈ 0（mod 360）」校验，容差 ±10°
- **算术验证（math）**：随机生成加 / 减 / 乘算式（减法保证非负），用户输入结果；答案只存服务端，不随挑战下发
- **图标点选（icon）**：图片上放置 3 个目标图标（三角形 / 圆形 / 方形 / 星形 / 心形 / 菱形）+ 3–6 个干扰图标，按提示顺序点击目标；带随机颜色 / 大小 / 旋转
- **统一题型支持**：`VERIFIER_TYPES` 扩展为 `slider / click / rotate / math / icon`；控制台验证器表单与后台「主站登录验证码」下拉均可选 5 种题型；验证器列表与系统设置显示中文题型名
- **前端组件**（`public/captcha.js`）：新增旋转滑块（`.is-rotate-mode` 圆形图片）、算式输入（`.captcha-math`，自动聚焦 + 回车提交）、SVG 图标点选（`.captcha-click-icon`）；`examples/test-app` 副本同步
- 开发者文档的验证码流程与接口描述更新为多题型
- 测试：256 项（新增 `test/captcha-types.test.js` 5 项）；浏览器实测旋转 / 算术 / 图标点选均通过

## [1.13.1] - 2026-12-24

### Fixed（文字点选验证码 UI）
- **标题错误**：文字点选挑战的卡片标题不再固定显示「拖动滑块完成拼图」，改为「请依次点击：A → B → C」；点击后更新为「还需点击 N 个字符：…」，验证中/通过/失败也会同步标题（成功状态显示「验证通过」）
- **缺少干扰字符**：图片上现在除 3 个目标字符外，还会随机放置 3–6 个干扰字符（按难度），干扰字符不会与目标字符相同；保持 3 个目标字符与点击顺序校验
- **视觉增强**：字符带随机颜色、字号（24–32px）与旋转角度（±22°），并加强描边阴影；字符按 5×2 网格 + 随机偏移布局，互不重叠
- 说明：点击顺序提示与进度现在对用户可见，不再只存在于屏幕阅读器的 hidden 状态

## [1.13.0] - 2026-12-23

### Added（主站自有验证系统）
- **主站独立系统验证器**：`cvk_aurora_login`（不占用用户配额、不暴露 keySecret），登录页与注册页统一使用；主站验证器题型与难度由系统设置控制，创建时与修改后自动同步
- **登录验证码默认始终要求**：新增 `LOGIN_CAPTCHA_MODE`（`always` 默认 / `after_failures` / `off`）；登录页默认展示验证码，未完成不能登录；验证码提示文案按策略区分（始终要求 / 连续失败后）
- **后台「主站登录验证码」设置**：`/admin/settings` 可切换触发策略、题型（滑块拼图 / 文字点选）与难度 1-5，写入 `settings` 集合并记录 `admin.settings_updated` 审计
- 文字点选验证码支持直接提交 JSON 字符串答案（无预校验场景）
- 测试：251 项（新增 system-captcha 5）

## [1.12.2] - 2026-12-23

### Changed
- **登录页通行密钥入口与错误提示更轻量**：把「使用通行密钥登录」从大按钮改为带钥匙图标的链接式按钮（悬停浅蓝胶囊），错误提示从红色 alert 大框改为按钮下方一行小字（`.passkey-error`），不再与表单级错误框并列；MFA 页的通行密钥错误同步改为小字

## [1.12.1] - 2026-12-23

### Fixed
- **登录页 / MFA 页出现空白红色提示条**：`[hidden]` 属性被 `.alert { display: flex }` 覆盖导致隐藏失效；新增全局 `[hidden] { display: none !important; }` 规则，通行密钥错误提示与「不支持通行密钥」提示只在真正需要时显示

## [1.12.0] - 2026-12-22

### Added（第三梯队收尾）
- **强制 MFA 策略**：`settings` 集合 + `src/auth/settings.js`；`/admin/settings` 开关「强制所有用户开启二次验证」，未绑定 MFA 的用户登录后仅可访问 MFA 设置页（退出 / 语言 / 静态资源除外），完成后恢复；记录 `admin.settings_updated` 审计
- **后台系统设置页**：`/admin/settings`（安全策略开关 + 只读运行参数：管理员邮箱、验证码阈值、会话绑定、存储后端、邮件模式），侧栏新增「系统设置」
- **账户数据导出与删除**：`GET /account/export`（个人数据 JSON，不含密码哈希 / MFA 密钥 / 恢复码哈希）、`POST /account/delete`（密码 + `DELETE` 确认，级联清理会话 / 授权 / 客户端 / 令牌 / 验证器 / MFA 记录），账户页新增「数据与隐私」卡片
- **Passkey（WebAuthn）**：`src/auth/webauthn.js`（CBOR 解码、COSE ES256 公钥、DER→P1363、注册 / 登录验证）、`src/routes/webauthn.js`（challenge / 注册 / 删除 / 登录）、`public/webauthn.js`（navigator.credentials）、`/account/mfa` 通行密钥区块与 `/login` 登录按钮；`amr` 记录 `passkey`
- 测试：246 项（新增 require-mfa 4、account-delete 3、webauthn 5、passkey-flow 3）

## [1.11.0] - 2026-12-22

### Added（第三梯队：功能细节）
- **注册验证码**：注册页要求完成安全验证（复用系统验证器，挑战一次性消费）；失败记 `user.register_captcha_failed` 审计
- **管理员全量审计导出**：`GET /admin/audit/export`（按当前筛选导出全部用户 CSV，导出动作写 `admin.audit_exported` 审计），管理页导出按钮改为"当前筛选"
- **会话设备识别**：`src/util/user-agent.js` 解析浏览器 / 系统，活动页会话列表显示「浏览器 · 系统」
- **新设备登录提醒**：登录时对比历史 `user.login` 的 IP + UA 指纹，首次出现的新组合记 `user.new_device` 审计并发送提醒邮件（邮件失败不影响登录）；审计记录新增 `uaHash` 字段
- 测试：231 项（新增 register-captcha 3、admin-export 4、new-device 3）

## [1.10.0] - 2026-12-22

### Added（第二梯队：工程化与可运维）
- **Prometheus 指标**：`GET /metrics` 输出 text/plain 0.0.4 格式指标（运行时长、用户 / 客户端 / 会话、按类型聚合的审计事件与验证码用量）；`METRICS_TOKEN` 可开启 Bearer 鉴权
- **OpenAPI 3.0**：`GET /openapi.json`（`src/docs/openapi.js`），覆盖 OIDC/OAuth、动态注册、验证码公共服务与运维端点，并与发现文档端点保持一致
- **容器化**：`Dockerfile`（node:22-alpine、非 root 运行、数据卷）+ `docker-compose.yml`（auth / rp / test-app）+ `.dockerignore`；已实测构建与容器内健康检查
- **SQLite 后端接入**：`STORAGE_BACKEND=sqlite` 启用 `node:sqlite` 后端（与 JSON Store 同 API），默认仍为 JSON
- **测试隔离**：`test/helpers.js` 新增 `withAurora()`（独立数据目录 / Store / 限流计数，自动清理）；新增隔离验证用例
- 测试：221 项（新增 metrics 3、openapi 3、docker 3、sqlite 3、isolation 4）

## [1.9.0] - 2026-12-22

### Added（第一梯队：功能闭环）
- **SMTP 邮件发送器（零依赖）**：`createSmtpMailer` / `sendSmtp` 基于 node:net / node:tls 实现 SMTP 会话（EHLO、STARTTLS 升级、AUTH LOGIN/PLAIN、MAIL/RCPT/DATA/QUIT），UTF-8 主题 RFC 2047 编码、base64 正文；配置 `SMTP_HOST` 时自动切换，否则保持 console 日志
- **界面语言（i18n）**：`src/i18n/index.js` 中英双语字典；`POST /lang` 切换并写入 `aurora_lang` Cookie；登录、注册、找回/重置密码、错误页、MFA 登录、前台/后台导航与后台外壳均已双语；前台页脚与后台顶栏提供切换按钮
- **MFA 二维码（零依赖 QR）**：`src/util/qrcode.js` 实现字节模式 QR 编码（纠错 M、版本 1-10、自动掩码、SVG/data URL 输出），与参考实现逐格一致；MFA 设置页展示二维码，保留手动密钥与 otpauth 链接
- **文字点选题型**：验证器设置 `type` 支持 `slider` / `click`；文字点选随机放置 3 个字符并打乱顺序，服务端校验点击点是否落在对应字符框内；前端支持字符叠加、按序点击标记与自动提交；控制台表单可选题型、列表显示题型
- 测试：205 项（新增 smtp 6、i18n 4、qrcode 5、captcha-click 5）

## [1.8.0] - 2026-12-22

### Changed
- **炫彩主题重写，对齐前台设计语言**（原先的深色玻璃 + 赛博紫与前台 Google 风格割裂）：改用与前台一致的变量体系——白底、Aurora 蓝 `#1a73e8`、16px 圆角白卡、胶囊形按钮与徽章、细边框、柔和阴影；"炫彩"体现在 Aurora 蓝→紫→青渐变（顶栏、当前页签、侧栏激活项、主按钮、面板圆点、时间线圆点）；左侧导航改为白底（当前项浅蓝软底 + 蓝色左边线），表格改为白底细分割线

## [1.7.0] - 2026-12-22

### Added
- **管理后台双主题（经典 OA / 炫彩）**：顶栏右上角新增「经典 / 炫彩」切换按钮，选择写入 `aurora_admin_theme` Cookie（仅 `/admin` 路径），刷新与跨页面保持
  - 经典主题（默认）：蓝色渐变顶栏 + 绿色高亮（传统 OA / 客户操作平台风格）
  - 炫彩主题（`public/admin-vivid.css`，`body.adm-vivid`）：紫→蓝→青渐变顶栏与彩色渐变条、霓虹粉彩高亮页签与侧栏选中项、深色玻璃左侧导航、粉彩光斑背景、圆角玻璃面板与发光圆点、荧光徽章与紫色渐变主按钮
- 新增 `POST /admin/theme` 主题切换路由（管理员权限 + CSRF + `next` 防开放重定向）
- 测试：185 项（新增 theme 4 项：默认经典、切换炫彩并保持、非管理员/未登录拒绝、next 防开放重定向且不影响前台）

## [1.6.1] - 2026-12-22

### Changed
- **管理后台图标改为拟物化风格**：品牌 Logo、左侧「功能导航」六个菜单图标（显示器 / 用户 / 客户端 / 审计文档 / 房子 / 文档）全部重做为带渐变、高光、投影的拟物 SVG；状态栏小图标改为带高光的彩色圆角方块；面板标题绿点改为径向渐变高光圆点；选中菜单项、当前页签与主按钮加入顶部高光渐变
- 补齐用户详情页截图 `docs/screenshots/admin-user-detail.png`

## [1.6.0] - 2026-12-22

### Changed
- **管理后台重做为 OA 风格独立布局**（对照传统「客户操作平台」截图结构）：
  - 双行蓝色渐变顶栏：品牌行（Logo + 双行标题 + 欢迎/消息/前台/帮助/退出）与主菜单行（系统 / 用户 / 客户端 / 审计，当前页签绿色高亮 + 右侧公告条）
  - 左侧「功能导航」蓝色标题栏 + 彩色图标菜单（系统概览 / 用户管理 / 客户端管理 / 审计日志 / 返回前台 / 开发者文档），当前项绿色渐变高亮、右侧箭头
  - 顶部状态栏（用户总数、客户端、活跃会话、近 7 天登录与失败，带图标与快捷按钮）
  - 三列卡片网格：绿色圆点标题栏面板 + 「更多 ›」链接，含用户查询表单、系统概览列表、最近管理操作、最近登录失败、最近登录、快捷入口、系统提示、常见问题
  - 表格页（用户 / 客户端 / 审计）统一为 OA 表格：浅蓝表头、斑马纹、紧凑行高、绿色主按钮、蓝色次按钮
  - 响应式：≤1100px 两列、≤820px 紧凑顶栏、≤640px 单列 + 横向菜单
- 修复管理页内联样式导致的 CSP `style-src 'self'` 报错（改用语义类名）

## [1.5.0] - 2026-12-22

### Changed
- 管理后台首次独立布局（后被 1.6.0 重做）

## [1.4.0] - 2026-12-22

### Security（第二优先级安全加固）
- **MFA 密钥加密**：TOTP 密钥改用 AES-256-GCM 加密存储（`enc:v1:` 前缀，随机 IV + auth tag）；主密钥来自 `MFA_ENCRYPTION_KEY` 或自动生成 `data/.mfa-key`（600）；启动时幂等迁移历史明文密钥
- **限流持久化**：新增 `createStoreRateStore`，限流与登录失败计数落入 `rateLimits` 集合，重启不清零、多实例可共享；`createRateLimiter` 支持注入计数存储
- **会话绑定**：会话记录 UA 指纹并在每次请求校验，UA 不符即作废会话（`SESSION_BIND_UA=0` 可关）
- **恢复码提醒**：剩余 ≤2 个提示偏低，用尽时红色警告
- **登录验证码按 IP + 账号触发**：失败计数同时按 IP 与 IP+账号维护，避免同一 NAT 下互相连累
- 测试：181 项（新增 hardening 8 项）

## [1.3.0] - 2026-12-22

### Added
- **OIDC 认证上下文（amr / acr）**：ID Token 写入 `amr`（`["pwd"]`、`["pwd","otp"]`、含 `recovery-code`）与 `acr`（`urn:aurora-id:acr:password` / `urn:aurora-id:acr:mfa`）；会话记录认证方法；刷新令牌后保持；发现文档新增 `acr_values_supported` 与 `amr`/`acr` claims；授权端点支持 `acr_values=urn:aurora-id:acr:mfa`（`unmet_authentication_requirements` / 强制重新认证）
- **管理后台（`/admin`）与角色体系**：`users.role`（admin/user）+ `ADMIN_EMAILS`（默认演示账户）；概览、用户管理（搜索/禁用/启用/强制下线/授予撤销管理员、不可操作自己）、客户端管理（含动态注册未认领、禁用/启用）、审计日志检索（按用户/客户端/类型筛选 + 分页）；侧边栏与顶栏按角色显示入口
- **动态注册客户端可认领（`/apps/claim`）**：DCR 客户端标记来源与注册 IP，注册方凭 client_id + client_secret 认领后归入自己账户；DCR 响应新增 `owner_claim_url`；统一错误提示防信息泄露
- **登出联合（OIDC Session Management）**：客户端可登记 `backchannel_logout_uri` / `frontchannel_logout_uri`；登出时 POST 签名 `logout_token`（RS256、`events`/`aud`/`jti`、无 nonce，失败重试一次并记审计），并以隐藏 iframe 加载 front-channel 地址（登出页放宽 `frame-src`）
- 测试：173 项（新增 acr 6、admin 5、dcr-claim 3、logout-notify 5）

## [1.2.0] - 2026-12-22

### Added
- 滑块验证码服务：多租户验证器（每用户 5 个、单客户端绑定）、自定义图片 URL、IP 白黑名单、容差/难度/TTL、Key Secret 轮换、公共 challenge/verify API、控制台管理页
- 验证器用量统计：记录签发/通过/失败/白名单免验证事件（保留 30 天）；列表页总览 + 每个验证器用量页（累计、今日、通过率、最近 7 天 SVG 趋势图、最近 50 条明细）
- 验证码前端：Cloudflare 风格触发卡片（点击后转圈做环境检测并轮换步骤文案），随后卡片放大展开为滑块拼图，验证通过后收起为绿色"验证通过"卡片；拼图与缺口同高对齐、细轨道 + 胶囊手柄；含展开/吸附/彩带/脉冲环/抖动等动效（支持 prefers-reduced-motion）；测试站点登录页启用
- 验证码图片：内置 10 张 320×160 图（public/captcha/），挑战随机选用
- **服务端裁剪图片**：服务端按随机缺口生成缺口遮罩 PNG 与拼图块 PNG，挑战响应不再下发缺口 X 坐标；验证通过后才返回 targetX 供吸附动画；自定义图片 URL 回退兼容模式；新增 `scripts/build-captcha-raw.py` 与 `src/captcha/raw/`
- **二次验证（TOTP）**：零依赖 TOTP（RFC 6238，30s/SHA1/6 位，±1 时间窗）与 8 个一次性恢复码（只存哈希）；`/account/mfa` 设置向导（密钥 / otpauth 链接 / 动态码确认）、关闭与重新生成恢复码需当前密码；登录新增 `/login/mfa` 两步验证页，失败 5 次锁定并要求重新登录
- **主站登录自适应验证码**：同一 IP 连续登录失败 3 次后（`LOGIN_CAPTCHA_AFTER`）要求先完成内置系统验证器的滑块验证；新增 `/login/captcha/challenge` 与 `/login/captcha/verify`
- **限流**：验证码接口（`/captcha/*`、`/login/captcha/*`）与注册、找回密码、重置密码、邮箱验证、重发验证邮件均按 IP 限流
- **开发者文档**（`/docs`）新增「验证码服务（滑块拼图）」章节：接入流程、challenge/verify 端点、响应模式（image / legacy）与安全要点、前端组件用法、服务端代理 + 登录二次校验示例、错误与返回字段
- 第三方许可：新增 THIRD_PARTY_NOTICES.md、third_party/AJ-Captcha/LICENSE 与 NOTICE.md
- 测试：154 项（验证码 12、两步验证 7、登录验证码 3 等）

## [Unreleased]

### Added
- （待续）

## [1.0.0] - 2026-12-20

### Added
- 零依赖自研 Web 框架（路由、模板引擎、Cookie、静态资源、CSP）
- OAuth 2.0 授权码 + PKCE(S256)、OIDC ID Token(RS256)、JWKS、UserInfo、刷新轮换与重放检测、撤销、单点登出
- 账户中心、开发者控制台、Google 风格 UI、示例 RP 与测试应用
- 控制台侧边栏与完整开发者文档
- 121 项自动化测试，GitHub Actions CI（Node 22 / 24）
- 许可：CC BY-NC-SA 4.0
