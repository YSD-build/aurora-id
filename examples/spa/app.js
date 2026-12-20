/* Aurora ID SPA 示例：纯前端 PKCE + 授权码（教学用途，生产请后端验签） */
const $ = (id) => document.getElementById(id);
const issuer = () => $('issuer').value.replace(/\/+$/, '');
const clientId = () => $('clientId').value.trim();
const redirectUri = () => location.origin + location.pathname;
const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const random = (n) => b64url(crypto.getRandomValues(new Uint8Array(n)));

async function discovery() {
  const res = await fetch(issuer() + '/.well-known/openid-configuration');
  return res.json();
}
async function pkce() {
  const verifier = random(32);
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return { verifier, challenge: b64url(digest) };
}
$('login').onclick = async () => {
  const d = await discovery();
  const { verifier, challenge } = await pkce();
  const state = random(24), nonce = random(16);
  sessionStorage.setItem('pkce', JSON.stringify({ verifier, state, nonce }));
  const url = new URL(d.authorization_endpoint);
  Object.entries({ response_type: 'code', client_id: clientId(), redirect_uri: redirectUri(), scope: 'openid email profile', state, nonce, code_challenge: challenge, code_challenge_method: 'S256' }).forEach(([k, v]) => url.searchParams.set(k, v));
  location.href = url.toString();
};
$('logout').onclick = () => { sessionStorage.clear(); location.href = issuer() + '/logout'; };
(async () => {
  const params = new URLSearchParams(location.search);
  const savedRaw = sessionStorage.getItem('pkce');
  if (!params.get('code') || !savedRaw) return;
  const saved = JSON.parse(savedRaw);
  if (params.get('state') !== saved.state) { $('out').textContent = 'state 校验失败'; return; }
  const d = await discovery();
  const body = new URLSearchParams({ grant_type: 'authorization_code', code: params.get('code'), redirect_uri: redirectUri(), code_verifier: saved.verifier, client_id: clientId() });
  // 注意：示例客户端为 public client；机密客户端密钥不得放在前端
  const res = await fetch(d.token_endpoint, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body });
  const tokens = await res.json();
  if (!res.ok) { $('out').textContent = '令牌交换失败：' + JSON.stringify(tokens); return; }
  const payload = JSON.parse(atob(tokens.id_token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
  $('out').textContent = '登录成功（仅前端解析，未验签）\n' + JSON.stringify(payload, null, 2);
  $('login').hidden = true; $('logout').hidden = false;
  history.replaceState(null, '', location.pathname);
})();
