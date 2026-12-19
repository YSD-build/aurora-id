# 公网部署与域名绑定

本目录提供把 Aurora ID 对外发布所需的全部文件：Caddy 反向代理片段、systemd 服务模板、环境变量示例与一键绑定脚本。

> 架构：`浏览器 ──HTTPS(443)──▶ Caddy（自动申请/续期 Let's Encrypt 证书，80→443 重定向）──HTTP──▶ 127.0.0.1:4000（认证中心） / 127.0.0.1:4100（示例 RP）`。
> 应用只监听回环地址，不直接暴露 4000/4100；HTTPS 终止在 Caddy。

## 当前已部署实例（本机）

| 角色 | 地址 | 说明 |
| --- | --- | --- |
| 认证中心 | <https://sso.tokenr.xyz> | 登录 / 注册 / 开发者控制台 `/apps` |
| 示例 RP（OIDC 调试） | <https://app.tokenr.xyz> | 展示 ID Token 验签、userinfo、刷新令牌等细节 |
| 测试应用 | <https://test.tokenr.xyz> | 主页 + 本地账号密码登录 + "其他登录方式：Aurora ID 登录" + 控制台（登录时间 / 退出登录） |
| 发现文档 | <https://sso.tokenr.xyz/.well-known/openid-configuration> | — |

DNS 均在 Cloudflare `tokenr.xyz` zone：`sso` / `app` / `test` 三条 A 记录 → `3.140.208.36`（DNS only，灰云）。服务由 systemd 托管并开机自启：`aurora-auth.service`、`aurora-rp.service`、`aurora-test-app.service`；环境变量在 `/etc/aurora-id/`（`auth.env`、`rp.env`、`test-app.env`）；Caddy 站点块在 `/etc/caddy/Caddyfile` 的 `# >>> aurora-id` 标记之间；HTTPS 证书由 Caddy 通过 Let's Encrypt 自动申请与续期。Aurora ID 演示账号 `alice@aurora.dev` / `Aurora#2026`；测试应用本地测试账号 `tester@test.local` / `Test#2026`、`admin@test.local` / `Admin#2026`。

## Cloudflare 托管域名（自动写入 DNS）

`tokenr.xyz` 的 zone 在 Cloudflare（zone id `fa02157a1306879d159217a5f693526d`），可用仓库脚本自动创建/更新 A 记录：

```bash
# 凭据：环境变量 CF_API_TOKEN，或 ~/.cf_auth（chmod 600，形如 CF_API_TOKEN=...）
node deploy/cf-dns.mjs sso.tokenr.xyz app.tokenr.xyz test.tokenr.xyz          # 自动探测公网 IP；DNS only（灰云）
node deploy/cf-dns.mjs sso.tokenr.xyz app.tokenr.xyz test.tokenr.xyz --ip 1.2.3.4
# 然后绑定/切换服务（第三个参数为可选的测试应用域名）
sudo ./deploy/bind-domain.sh sso.tokenr.xyz app.tokenr.xyz test.tokenr.xyz
```

- 默认 `proxied=false`（灰云）：Cloudflare 只做 DNS 解析，HTTPS 由源站 Caddy + Let's Encrypt 终止，证书签发不受代理模式影响
- 若希望走 Cloudflare 代理（橙云），加 `--proxied`，并把 Cloudflare SSL/TLS 模式设为 **Full (strict)**，且首次签发证书时建议先以灰云完成（或改用 DNS-01）
- 脚本幂等：同名 A 记录会被更新；同名 AAAA/CNAME 会被报告为冲突而不删除
- `tokenr.cn` 仍托管在 `freens1/2.jdgslb.com`，没有 API 凭据，只能在其面板手工添加 A 记录后再运行 `bind-domain.sh`
- 三个域名解析到本机后，建议在服务器 `/etc/hosts` 添加自解析条目（`127.0.0.1 sso.tokenr.xyz app.tokenr.xyz test.tokenr.xyz`），这样即使本机 DNS 缓存滞后，服务端与本地脚本也能稳定访问自己的公网域名

> 部署为公网模式后，请通过上面的公网地址走登录流程（`http://localhost:4100` 仅能查看页面，回调在公网域名下完成，localhost 会话不参与）。需要恢复纯本机开发时，先 `sudo systemctl disable --now aurora-auth aurora-rp`，再执行 `npm run seed && npm start` 与 `npm run demo:rp`。

## 前置条件

1. 一台有公网 IP 的 Linux 主机（本项目验证环境：Ubuntu 24.04，公网 IP `3.140.208.36`），Node.js ≥ 20.6。
2. 防火墙 / 云安全组放行 TCP **80** 与 **443**（Let's Encrypt HTTP-01 验证需要 80，访问需要 443）。
3. 已安装 Caddy（v2），并以 systemd 服务运行（`systemctl status caddy` 为 active；`/etc/caddy/Caddyfile` 可写）。
4. **域名解析**：在 DNS 服务商处为两个域名添加 A 记录，指向服务器公网 IP：
   - `sso.<你的域名>` → 公网 IP（认证中心）
   - `app.<你的域名>` → 公网 IP（示例应用；也可以只绑认证中心，示例应用继续用本机地址）
   确认生效：`dig +short sso.<你的域名>` 返回服务器 IP。

## 一键绑定

```bash
# 在项目根目录执行；脚本需要 sudo（写 /etc/caddy、/etc/aurora-id、systemd）
sudo ./deploy/bind-domain.sh sso.example.com app.example.com
```

脚本会：

1. 写入 `/etc/aurora-id/auth.env` 与 `/etc/aurora-id/rp.env`（`ISSUER=https://sso.example.com`、`PUBLIC_RP_URL=https://app.example.com`、`RP_BASE_URL`、`COOKIE_SECURE=1`、`TRUST_PROXY=1` 等）；
2. 从 `deploy/systemd/` 渲染并安装 `aurora-auth.service`、`aurora-rp.service`（开机自启、异常自动拉起，以项目目录属主用户运行）；
3. 备份 `/etc/caddy/Caddyfile`，在 `# >>> aurora-id` / `# <<< aurora-id` 标记之间写入/替换两个站点的反向代理块（可重复执行，幂等），通过 `caddy validate` 后重启 Caddy；
4. 重启两个服务并等待认证中心就绪（首次启动会用 `PUBLIC_RP_URL` 更新演示客户端的回调地址，并写入 `data/seed.json`）；
5. 探测 `https://sso.example.com/.well-known/openid-configuration` 验证对外可用。

> 如果 4000/4100 已被手工启动的进程占用，请先停掉它们（例如 `pkill -f 'src/server.js'`、`pkill -f 'rp-demo/server.js'`），避免 systemd 服务绑定失败。

## 绑定后验证

```bash
curl -s https://sso.example.com/healthz
curl -s https://sso.example.com/.well-known/openid-configuration | head -c 400
curl -s -o /dev/null -w '%{http_code}\n' https://app.example.com/
# 浏览器打开：
#   https://sso.example.com/            认证中心首页
#   https://sso.example.com/apps       开发者控制台
#   https://app.example.com/           示例 RP，点击"使用 Aurora ID 登录"
# 演示账号：alice@aurora.dev / Aurora#2026（公网演示请在控制台或 data/seed.json 中更换）
```

首次访问可能需要几秒等待 Caddy 完成证书签发；如果超时，查看 `journalctl -u caddy -n 50`。

## 运维

```bash
systemctl status aurora-auth aurora-rp caddy        # 状态
journalctl -u aurora-auth -f                        # 认证中心日志（JSON 行）
journalctl -u aurora-rp -f                          # 示例 RP 日志
systemctl restart aurora-auth                       # 重启认证中心（修改 env 后）
nano /etc/aurora-id/auth.env                        # 调整配置（例如更换域名后重跑脚本更稳妥）
```

- 应用数据、签名密钥与演示凭据在 `<项目目录>/data/`（`db.json`、`signing-keys.json`、`seed.json`）。
- 更换域名后：重新执行 `sudo ./deploy/bind-domain.sh <新认证域名> <新应用域名>`。issuer 变化后旧令牌失效、需要重新登录；旧的回调地址会保留在演示客户端上（便于本机开发）。
- 回退到本机开发：`sudo systemctl disable --now aurora-auth aurora-rp`，再按 README 使用 `npm start` / `npm run demo:rp`。

## 没有域名时的临时方案：`*.sslip.io`

`sslip.io` 提供指向 IP 的泛解析：`sso.3.140.208.36.sslip.io`、`app.3.140.208.36.sslip.io` 会自动解析到 `3.140.208.36`，无需 DNS 配置即可通过 Caddy 申请证书对外访问。它只适合临时演示，正式对外请使用自己的域名（当前已切换到 `sso.tokenr.xyz` / `app.tokenr.xyz`）。

## 安全清单（公网暴露时建议核对）

- [x] 只监听 127.0.0.1，由 Caddy 终结 HTTPS；`ISSUER` 为 `https://` 时登录 Cookie 自动 `Secure`
- [x] 安全响应头：CSP、`X-Frame-Options: DENY`、`nosniff`、`Referrer-Policy: no-referrer`；Caddy 追加 HSTS
- [x] 登录失败限流（默认同一 IP 10 分钟内最多失败 15 次，可用 `LOGIN_MAX_FAILURES` / `LOGIN_WINDOW_SECONDS` 调整）
- [x] `TRUST_PROXY=1` 时审计/限流使用 Caddy 覆盖写入的 `X-Real-IP`，客户端无法伪造
- [ ] 更换演示账号密码、在控制台创建正式客户端，并删除/重置演示客户端
- [ ] 注册入口目前对公网开放（可注册新账号）；如需关闭，请按业务在 `src/routes/pages.js` 增加开关
- [ ] 生产环境建议改用数据库存储、HSM/KMS 托管签名密钥并定期轮换、增加注册与令牌端点限流、接入监控告警（详见根目录 README「生产化建议」）
