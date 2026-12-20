#!/usr/bin/env node
/**
 * Aurora ID CLI 示例：本地临时回调服务器 + PKCE 授权码流程（零依赖）。
 * 用法：node examples/cli/index.js --issuer https://sso.tokenr.xyz --client-id test-app --client-secret SECRET
 */
import http from 'node:http';
import crypto from 'node:crypto';
import { exec } from 'node:child_process';

const args = process.argv.slice(2);
function arg(name, fallback) {
  const i = args.indexOf('--' + name);
  return i >= 0 ? args[i + 1] : fallback;
}
const issuer = String(arg('issuer', 'http://localhost:4000')).replace(/\/+$/, '');
const clientId = arg('client-id', 'test-app');
const clientSecret = arg('client-secret', '');
const port = Number(arg('port', 4399));
const redirectUri = 'http://127.0.0.1:' + port + '/callback';
const b64url = (buf) => buf.toString('base64url');
const random = (n) => b64url(crypto.randomBytes(n));

const verifier = random(32);
const challenge = b64url(crypto.createHash('sha256').update(verifier, 'ascii').digest());
const state = random(24);
const nonce = random(16);

const d = await (await fetch(issuer + '/.well-known/openid-configuration')).json();
const url = new URL(d.authorization_endpoint);
Object.entries({ response_type: 'code', client_id: clientId, redirect_uri: redirectUri, scope: 'openid email profile', state, nonce, code_challenge: challenge, code_challenge_method: 'S256' }).forEach(([k, v]) => url.searchParams.set(k, v));

const server = http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    if (u.pathname !== '/callback') { res.end('ok'); return; }
    if (u.searchParams.get('state') !== state) throw new Error('state 不匹配');
    const code = u.searchParams.get('code');
    if (!code) throw new Error(u.searchParams.get('error_description') || '缺少 code');
    const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: verifier });
    const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (clientSecret) headers.Authorization = 'Basic ' + Buffer.from(encodeURIComponent(clientId) + ':' + encodeURIComponent(clientSecret)).toString('base64');
    else body.set('client_id', clientId);
    const tokenRes = await fetch(d.token_endpoint, { method: 'POST', headers, body });
    const tokens = await tokenRes.json();
    if (!tokenRes.ok) throw new Error('令牌交换失败: ' + JSON.stringify(tokens));
    const info = await (await fetch(d.userinfo_endpoint, { headers: { Authorization: 'Bearer ' + tokens.access_token } })).json();
    console.log('\n登录成功：', JSON.stringify(info, null, 2));
    console.log('ID Token 声明：', JSON.stringify(JSON.parse(Buffer.from(tokens.id_token.split('.')[1], 'base64url')), null, 2));
    res.end('<h1>登录成功，可以关闭此窗口</h1>');
    setTimeout(() => { server.close(); process.exit(0); }, 300);
  } catch (e) {
    console.error('失败:', e.message);
    res.end('<h1>失败：' + e.message + '</h1>');
    setTimeout(() => { server.close(); process.exit(1); }, 300);
  }
});
server.listen(port, '127.0.0.1', () => {
  console.log('请在浏览器打开以下地址完成登录：\n' + url.toString());
  const cmd = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'start' : 'xdg-open';
  exec(cmd + ' "' + url.toString() + '"', () => {});
});
