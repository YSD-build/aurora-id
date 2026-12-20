# CLI 示例（Node.js 零依赖）

命令行演示：启动本地临时回调服务器 → 打开浏览器授权 → 换令牌 → 打印 userinfo 与 ID Token 声明。

## 运行
```bash
node examples/cli/index.js --issuer https://sso.tokenr.xyz --client-id test-app --client-secret <密钥>
```

参数：`--issuer`、`--client-id`、`--client-secret`、`--port`（默认 4399）。
需先在控制台为客户端登记 `http://127.0.0.1:4399/callback` 为回调地址。
