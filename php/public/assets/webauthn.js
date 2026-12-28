(function () {
  'use strict';

  function b64urlToBuf(value) {
    var s = String(value || '').replace(/-/g, '+').replace(/_/g, '/');
    var pad = '='.repeat((4 - (s.length % 4)) % 4);
    var bin = atob(s + pad);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out.buffer;
  }

  function bufToB64url(buf) {
    var bytes = new Uint8Array(buf);
    var bin = '';
    for (var i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function csrfToken() {
    var input = document.querySelector('input[name="_csrf"]');
    return input ? input.value : '';
  }

  function showError(el, message) {
    if (el) { el.textContent = message; el.hidden = false; }
    else if (window.alert) window.alert(message);
  }

  function supportCheck() {
    if (!window.PublicKeyCredential || !navigator.credentials) {
      document.querySelectorAll('[data-passkey-register], [data-passkey-login]').forEach(function (el) {
        el.hidden = true;
      });
      var notice = document.querySelector('[data-passkey-unsupported]');
      if (notice) notice.hidden = false;
      return false;
    }
    return true;
  }

  async function registerPasskey(btn) {
    var errorEl = document.querySelector('[data-passkey-error]');
    if (errorEl) errorEl.hidden = true;
    try {
      var res = await fetch('/account/passkeys/challenge', { headers: { Accept: 'application/json' } });
      var data = await res.json();
      if (!data.ok) return showError(errorEl, data.error || '无法获取注册挑战');
      var options = data.options;
      options.challenge = b64urlToBuf(options.challenge);
      options.user.id = b64urlToBuf(options.user.id);
      options.excludeCredentials = (options.excludeCredentials || []).map(function (c) {
        return { type: c.type, id: b64urlToBuf(c.id), transports: c.transports };
      });
      var credential = await navigator.credentials.create({ publicKey: options });
      var body = {
        _csrf: csrfToken(),
        challengeId: data.challengeId,
        name: btn.getAttribute('data-name') || '通行密钥',
        id: credential.id,
        clientDataJSON: bufToB64url(credential.response.clientDataJSON),
        attestationObject: bufToB64url(credential.response.attestationObject),
      };
      var saved = await fetch('/account/passkeys', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      var result = await saved.json();
      if (result.ok) { window.location.reload(); return; }
      showError(errorEl, result.error || '注册失败');
    } catch (error) {
      showError(errorEl, error && error.message ? error.message : '注册失败');
    }
  }

  async function loginWithPasskey(btn) {
    var errorEl = document.querySelector('[data-passkey-error]');
    if (errorEl) errorEl.hidden = true;
    var emailInput = document.querySelector('#login-email');
    var email = emailInput ? emailInput.value.trim() : '';
    if (!email) return showError(errorEl, '请先输入邮箱地址');
    try {
      var res = await fetch('/login/passkey/challenge?email=' + encodeURIComponent(email));
      var data = await res.json();
      if (!data.ok) return showError(errorEl, data.error || '该邮箱没有可用的通行密钥');
      var options = data.options;
      options.challenge = b64urlToBuf(options.challenge);
      options.allowCredentials = (options.allowCredentials || []).map(function (c) {
        return { type: c.type, id: b64urlToBuf(c.id), transports: c.transports };
      });
      var credential = await navigator.credentials.get({ publicKey: options });
      var params = new URLSearchParams(window.location.search);
      var body = {
        _csrf: csrfToken(),
        challengeId: data.challengeId,
        credentialId: credential.id,
        clientDataJSON: bufToB64url(credential.response.clientDataJSON),
        authenticatorData: bufToB64url(credential.response.authenticatorData),
        signature: bufToB64url(credential.response.signature),
        continue: params.get('continue') || '/account',
      };
      var loginRes = await fetch('/login/passkey', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      var result = await loginRes.json();
      if (result.ok) { window.location.href = result.redirect || '/account'; return; }
      showError(errorEl, result.error || '登录失败');
    } catch (error) {
      showError(errorEl, error && error.message ? error.message : '登录失败');
    }
  }

  function init() {
    if (!supportCheck()) return;
    document.querySelectorAll('[data-passkey-register]').forEach(function (btn) {
      btn.addEventListener('click', function () { registerPasskey(btn); });
    });
    document.querySelectorAll('[data-passkey-login]').forEach(function (btn) {
      btn.addEventListener('click', function () { loginWithPasskey(btn); });
    });
    document.querySelectorAll('[data-passkey-remove]').forEach(function (btn) {
      btn.addEventListener('click', async function () {
        var id = btn.getAttribute('data-passkey-remove');
        if (window.confirm && !window.confirm('确定删除该通行密钥？删除后该设备将无法用通行密钥登录。')) return;
        try {
          var res = await fetch('/account/passkeys/' + encodeURIComponent(id) + '/delete', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ _csrf: csrfToken() }),
          });
          var result = await res.json();
          if (result.ok) window.location.reload();
          else showError(document.querySelector('[data-passkey-error]'), result.error || '删除失败');
        } catch (error) {
          showError(document.querySelector('[data-passkey-error]'), '删除失败');
        }
      });
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
