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

## [1.0.0] - 2026-12-20

### Added
- 零依赖自研 Web 框架（路由、模板引擎、Cookie、静态资源、CSP）
- OAuth 2.0 授权码 + PKCE(S256)、OIDC ID Token(RS256)、JWKS、UserInfo、刷新轮换与重放检测、撤销、单点登出
- 账户中心、开发者控制台、Google 风格 UI、示例 RP 与测试应用
- 控制台侧边栏与完整开发者文档
- 121 项自动化测试，GitHub Actions CI（Node 22 / 24）
- 许可：CC BY-NC-SA 4.0
