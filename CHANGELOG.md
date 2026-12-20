# Changelog

All notable changes to this project will be documented in this file. Format based on Keep a Changelog.

## [1.1.0] - 2026-12-20

### Added (梯队 1-4)
- 账户体系：邮箱验证、找回密码、会话撤销与退出所有设备、客户端密钥宽限期、RFC 7591 动态客户端注册
- OAuth 协议：RFC 7662 令牌自省、client_credentials、JWKS 多密钥轮换、select_account 账户选择页
- 工程化：通用限流中间件、审计 CSV 导出、SQLite 后端示例、CORS 中间件
- 文档与示例：英文 README、贡献/安全文档、SPA 与 CLI 示例
- 测试：132 项自动化测试（新增 11 项四梯队覆盖）

## [Unreleased]

### Added
- 滑块验证码服务：多租户验证器（每用户 5 个、单客户端绑定）、自定义图片 URL、IP 白黑名单、容差/难度/TTL、Key Secret 轮换、公共 challenge/verify API、控制台管理页
- 验证器用量统计：记录签发/通过/失败/白名单免验证事件（保留 30 天）；列表页总览 + 每个验证器用量页（累计、今日、通过率、最近 7 天 SVG 趋势图、最近 50 条明细）
- 验证码前端：Cloudflare 风格触发卡片（点击后转圈做环境检测并轮换步骤文案），随后卡片放大展开为滑块拼图，验证通过后收起为绿色"验证通过"卡片；拼图与缺口同高对齐、细轨道 + 胶囊手柄；含展开/吸附/彩带/脉冲环/抖动等动效（支持 prefers-reduced-motion）；测试站点登录页启用
- 验证码图片：内置 10 张 320×160 图（public/captcha/），挑战随机选用，缺口由服务端随机生成坐标、前端以拼图遮罩显示
- 第三方许可：新增 THIRD_PARTY_NOTICES.md、third_party/AJ-Captcha/LICENSE 与 NOTICE.md
- 测试：143 项（新增 11 项验证码测试）

## [1.0.0] - 2026-12-20

### Added
- 零依赖自研 Web 框架（路由、模板引擎、Cookie、静态资源、CSP）
- OAuth 2.0 授权码 + PKCE(S256)、OIDC ID Token(RS256)、JWKS、UserInfo、刷新轮换与重放检测、撤销、单点登出
- 账户中心、开发者控制台、Google 风格 UI、示例 RP 与测试应用
- 控制台侧边栏与完整开发者文档
- 121 项自动化测试，GitHub Actions CI（Node 22 / 24）
- 许可：CC BY-NC-SA 4.0
