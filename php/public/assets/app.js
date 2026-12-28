/**
 * Aurora ID 前端交互脚本（原生 JavaScript，无第三方依赖）
 * 通过 /assets/app.js 以 defer 方式加载；CSP: script-src 'self'
 *
 * 提供的能力：
 *   1. [data-copy]           点击后复制其属性值到剪贴板，按钮短暂显示“已复制”
 *   2. [data-confirm]        表单提交前弹出确认框（作用于提交按钮）
 *   3. [data-toggle-password] 切换密码输入框的可见性
 */
(function () {
  'use strict';

  var COPY_FEEDBACK_MS = 2000;

  /* ---------- 剪贴板 ---------- */

  // 降级方案：Clipboard API 不可用（如非安全上下文）时，用隐藏 textarea + execCommand。
  function legacyCopy(text) {
    var helper = document.createElement('textarea');
    helper.className = 'clipboard-helper';
    helper.value = text;
    helper.setAttribute('readonly', '');
    helper.setAttribute('aria-hidden', 'true');
    helper.setAttribute('tabindex', '-1');
    document.body.appendChild(helper);
    var ok = false;
    try {
      helper.focus();
      helper.select();
      if (typeof helper.setSelectionRange === 'function') {
        helper.setSelectionRange(0, text.length);
      }
      ok = document.execCommand('copy');
    } catch (error) {
      ok = false;
    }
    helper.remove();
    return ok;
  }

  function copyText(value) {
    var text = String(value == null ? '' : value);
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return legacyCopy(text);
        }
      );
    }
    return Promise.resolve(legacyCopy(text));
  }

  function initCopyButtons() {
    var buttons = document.querySelectorAll('[data-copy]');
    Array.prototype.forEach.call(buttons, function (button) {
      var originalHtml = button.innerHTML;
      var resetTimer = null;

      if (!button.hasAttribute('aria-live')) {
        button.setAttribute('aria-live', 'polite');
      }

      button.addEventListener('click', function () {
        var value = button.getAttribute('data-copy');
        if (value === null) return;

        copyText(value).then(function (ok) {
          if (resetTimer) window.clearTimeout(resetTimer);
          button.setAttribute('data-copied', ok ? 'true' : 'false');
          button.textContent = ok ? '已复制' : '复制失败';
          resetTimer = window.setTimeout(function () {
            button.innerHTML = originalHtml;
            button.removeAttribute('data-copied');
            resetTimer = null;
          }, COPY_FEEDBACK_MS);
        });
      });
    });
  }

  /* ---------- 表单确认 ---------- */

  function initConfirmForms() {
    document.addEventListener(
      'submit',
      function (event) {
        var submitter = event.submitter || null;
        if (!submitter || typeof submitter.hasAttribute !== 'function') return;
        if (!submitter.hasAttribute('data-confirm')) return;
        var message = submitter.getAttribute('data-confirm') || '确定要继续吗？';
        if (!window.confirm(message)) {
          event.preventDefault();
          event.stopPropagation();
        }
      },
      true
    );
  }

  /* ---------- 密码可见性切换 ---------- */

  function resolvePasswordInput(button) {
    var selector = button.getAttribute('data-toggle-password');
    var input = null;
    if (selector) {
      try {
        input = document.querySelector(selector);
      } catch (error) {
        input = null;
      }
    }
    if (!input) {
      var wrapper = button.closest('.password-field');
      if (wrapper) input = wrapper.querySelector('input');
    }
    if (input && input.tagName === 'INPUT' && input.type !== 'password' && input.type !== 'text') {
      input = null;
    }
    return input;
  }

  function initPasswordToggles() {
    var buttons = document.querySelectorAll('[data-toggle-password]');
    Array.prototype.forEach.call(buttons, function (button) {
      button.addEventListener('click', function () {
        var input = resolvePasswordInput(button);
        if (!input) return;
        var reveal = input.type === 'password';
        input.type = reveal ? 'text' : 'password';
        button.textContent = reveal ? '隐藏' : '显示';
        button.setAttribute('aria-pressed', reveal ? 'true' : 'false');
        if (!button.hasAttribute('aria-controls') && input.id) {
          button.setAttribute('aria-controls', input.id);
        }
      });
    });
  }

  function init() {
    initCopyButtons();
    initConfirmForms();
    initPasswordToggles();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
