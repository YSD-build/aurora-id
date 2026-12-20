# 示例应用对照

| 示例 | 路径 | 特点 | 适合 |
| --- | --- | --- | --- |
| 服务端 RP | `examples/rp-demo/` | 服务端换令牌、JWKS 验签、userinfo、刷新令牌、诊断信息 | 学习标准服务端接入与验签细节 |
| 测试应用 | `examples/test-app/` | 本地账号密码 + 其他登录方式（Aurora ID）+ 控制台 | 体验双登录入口与 SSO |
| SPA | `examples/spa/` | 纯前端 PKCE，零依赖 | 理解前端授权码流程（不可用于生产） |
| CLI | `examples/cli/` | 本地回调服务器 + 浏览器授权 | 命令行/桌面应用场景 |

生产环境请始终在后端完成令牌交换与 ID Token 验签。
