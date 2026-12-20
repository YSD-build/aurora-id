/* ==========================================================================
 * Aurora 滑块拼图验证码组件（原生 JS，零依赖）
 * 外观布局与交互参考/改编自 AJ-Captcha（https://github.com/anji-plus/captcha，Apache-2.0），
 * 由 Aurora ID 以原生 JS 重写，适配品牌配色并增加动效（悬浮、磁吸提示、成功彩带、失败抖动等）。
 * 修改说明见 third_party/AJ-Captcha/NOTICE.md。
 *
 * 用法：给容器加 data-captcha="1" 与 data-endpoint（默认 /captcha），内部结构见 login.html。
 * 校验通过后会写入 #captcha-id / #captcha-answer（或容器内 [data-captcha-input-*]），随表单提交。
 * ========================================================================== */
(function () {
  'use strict';

  var PIECE_PATH = 'M 0 6 L 16 6 C 16 0 40 0 40 6 L 56 6 L 56 20 C 50 20 50 44 56 44 L 56 56 L 0 56 L 0 44 C 6 44 6 20 0 20 Z';
  var PIECE_SIZE = 56;
  var SLIDER_WIDTH = 46;
  var ARROW_SVG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';
  var CHECK_SVG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path data-draw d="M5 12.5l4.2 4.2L19 7"/></svg>';
  var CROSS_SVG = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';
  var CONFETTI_COLORS = ['#1a73e8', '#fbbc04', '#1e8e3e', '#d93025', '#9334e6', '#00acc1', '#ff7043'];

  function svgMask(x, y, w, h) {
    return '<svg viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">' +
      '<path class="captcha-hole" d="' + PIECE_PATH + '" transform="translate(' + x + ',' + y + ')" fill="rgba(8, 12, 20, .58)" stroke="rgba(255, 255, 255, .92)" stroke-width="2" stroke-linejoin="round"/>' +
      '</svg>';
  }

  function preload(url) {
    return new Promise(function (resolve) {
      var done = false;
      var finish = function () { if (!done) { done = true; resolve(); } };
      var img = new Image();
      img.onload = finish;
      img.onerror = finish;
      img.src = url;
      setTimeout(finish, 2500);
    });
  }

  function init(root) {
    var endpoint = root.getAttribute('data-endpoint') || '/captcha';
    var image = root.querySelector('[data-captcha-image]');
    var stage = root.querySelector('[data-captcha-stage]');
    var maskEl = root.querySelector('[data-captcha-mask]');
    var piece = root.querySelector('[data-captcha-piece]');
    var pieceInner = root.querySelector('[data-captcha-piece-inner]');
    var slider = root.querySelector('[data-captcha-slider]');
    var fill = root.querySelector('[data-captcha-fill]');
    var arrow = root.querySelector('[data-captcha-arrow]');
    var statusEl = root.querySelector('[data-captcha-status]');
    var tipEl = root.querySelector('[data-captcha-tip]');
    var refreshBtn = root.querySelector('[data-captcha-refresh]');
    var idInput = document.getElementById('captcha-id') || root.querySelector('[data-captcha-input-id]');
    var answerInput = document.getElementById('captcha-answer') || root.querySelector('[data-captcha-input-answer]');

    var challenge = null;
    var dragging = false;
    var startX = 0;
    var currentX = 0;
    var scale = 1;
    var verified = false;
    var loading = false;
    var dragStart = 0;
    var timers = [];

    function later(fn, ms) {
      var id = setTimeout(fn, ms);
      timers.push(id);
      return id;
    }
    function clearTimers() {
      timers.forEach(function (id) { clearTimeout(id); });
      timers = [];
    }
    function setStatus(text) {
      if (statusEl) statusEl.textContent = text;
    }
    function setTip(text) {
      if (tipEl) tipEl.textContent = text || '';
    }
    function stageWidth() {
      return stage.clientWidth || (challenge && challenge.width) || 320;
    }
    function pieceDisplaySize() {
      return PIECE_SIZE * scale;
    }
    function maxX() {
      return Math.max(0, stageWidth() - pieceDisplaySize());
    }

    function applyLayout() {
      if (!challenge) return;
      var w = challenge.width || 320;
      var h = challenge.height || 160;
      scale = stageWidth() / w;
      piece.style.width = PIECE_SIZE + 'px';
      piece.style.height = PIECE_SIZE + 'px';
      piece.style.transform = 'scale(' + scale + ')';
      piece.style.top = ((challenge.puzzleY || 0) * scale) + 'px';
      piece.style.left = currentX + 'px';
      if (pieceInner) {
        pieceInner.style.backgroundImage = 'url("' + challenge.imageUrl + '")';
        pieceInner.style.backgroundPosition = '-' + (challenge.puzzleX || 0) + 'px -' + (challenge.puzzleY || 0) + 'px';
      }
    }

    function resetSlider(animate) {
      currentX = 0;
      if (slider) slider.style.left = '0px';
      if (fill) fill.style.width = '0px';
      if (slider) slider.setAttribute('aria-valuenow', '0');
      if (arrow) arrow.innerHTML = ARROW_SVG;
      if (!piece) return;
      if (animate) {
        piece.style.transition = 'left .34s cubic-bezier(.2,.8,.2,1)';
        piece.style.left = '0px';
        later(function () { piece.style.transition = ''; }, 380);
      } else {
        piece.style.transition = '';
        piece.style.left = '0px';
      }
    }

    function render() {
      if (!challenge) return;
      currentX = 0;
      applyLayout();
      if (image) image.src = challenge.imageUrl;
      if (maskEl) maskEl.innerHTML = svgMask(challenge.puzzleX || 0, challenge.puzzleY || 0, challenge.width || 320, challenge.height || 160);
      if (idInput) idInput.value = challenge.id;
      setStatus('向右拖动滑块完成拼图');
      resetSlider(false);
      root.classList.add('is-new');
      later(function () { root.classList.remove('is-new'); }, 450);
    }

    async function load() {
      if (loading) return;
      loading = true;
      clearTimers();
      verified = false;
      challenge = null;
      if (idInput) idInput.value = '';
      if (answerInput) answerInput.value = '';
      root.classList.remove('is-success', 'is-error', 'is-verifying', 'is-near', 'is-dragging', 'is-bypassed');
      root.classList.add('is-loading');
      setStatus('安全验证加载中…');
      setTip('');
      resetSlider(false);
      try {
        var res = await fetch(endpoint + '/challenge', { cache: 'no-store', headers: { Accept: 'application/json' } });
        var data = await res.json().catch(function () { return {}; });
        if (!res.ok || data.error) throw new Error(data.error_description || '验证码加载失败');
        if (data.bypass) {
          root.classList.add('is-bypassed', 'is-success');
          setStatus('当前 IP 已免验证');
          if (idInput) idInput.value = '';
          if (answerInput) answerInput.value = 'bypass';
          return;
        }
        challenge = data;
        await preload(data.imageUrl);
        render();
      } catch (error) {
        setStatus(error && error.message ? error.message : '验证码加载失败，请点击刷新重试');
      } finally {
        root.classList.remove('is-loading');
        loading = false;
      }
    }

    function move(dx) {
      if (!challenge || verified) return;
      var limit = maxX();
      currentX = Math.max(0, Math.min(limit, currentX + dx));
      piece.style.left = currentX + 'px';
      slider.style.left = currentX + 'px';
      if (fill) fill.style.width = Math.min(stageWidth(), currentX + SLIDER_WIDTH / 2) + 'px';
      slider.setAttribute('aria-valuenow', String(Math.round(currentX / Math.max(1, limit) * 100)));
      var near = Math.abs(currentX / scale - (challenge.puzzleX || 0)) <= (challenge.tolerance || 8);
      root.classList.toggle('is-near', near && currentX > 4);
    }

    function fail(message) {
      root.classList.remove('is-verifying', 'is-near');
      root.classList.add('is-error');
      setStatus(message);
      setTip(message);
      if (arrow) arrow.innerHTML = CROSS_SVG;
      if (answerInput) answerInput.value = '';
      later(function () { resetSlider(true); }, 650);
      later(function () {
        root.classList.remove('is-error');
        if (arrow) arrow.innerHTML = ARROW_SVG;
        if (!dragging) load();
      }, 1050);
    }

    function launchConfetti() {
      if (!stage) return;
      if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
      for (var i = 0; i < 14; i++) {
        var s = document.createElement('span');
        s.className = 'captcha-confetti';
        var angle = Math.random() * Math.PI * 2;
        var dist = 40 + Math.random() * 70;
        s.style.setProperty('--tx', (Math.cos(angle) * dist * 1.5).toFixed(1) + 'px');
        s.style.setProperty('--ty', (Math.sin(angle) * dist - 20).toFixed(1) + 'px');
        s.style.setProperty('--rot', Math.round(Math.random() * 360) + 'deg');
        s.style.background = CONFETTI_COLORS[i % CONFETTI_COLORS.length];
        s.style.animationDelay = (Math.random() * 0.08).toFixed(2) + 's';
        stage.appendChild(s);
        (function (node) { setTimeout(function () { node.remove(); }, 1100); })(s);
      }
    }

    function submit() {
      if (!challenge || verified || loading) return;
      var answer = Math.round(currentX / scale);
      if (currentX < 3) {
        setStatus('请拖动滑块完成拼图');
        resetSlider(true);
        return;
      }
      if (answerInput) answerInput.value = String(answer);
      var elapsed = dragStart ? (performance.now() - dragStart) / 1000 : 0;
      var elapsedText = elapsed > 0 && elapsed < 30 ? elapsed.toFixed(2) + 's ' : '';
      root.classList.remove('is-near', 'is-error');
      root.classList.add('is-verifying');
      setStatus('正在验证…');
      setTip('正在验证…');
      fetch(endpoint + '/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: challenge.id, answer: answer }),
      }).then(function (res) {
        return res.json().catch(function () { return {}; });
      }).then(function (data) {
        if (data && data.ok) {
          verified = true;
          root.classList.remove('is-verifying');
          root.classList.add('is-success');
          var targetLeft = (challenge.puzzleX || 0) * scale;
          piece.style.transition = 'left .2s cubic-bezier(.2,.8,.2,1)';
          piece.style.left = targetLeft + 'px';
          slider.style.transition = 'left .2s cubic-bezier(.2,.8,.2,1)';
          slider.style.left = targetLeft + 'px';
          if (fill) fill.style.width = Math.min(stageWidth(), targetLeft + SLIDER_WIDTH / 2) + 'px';
          if (arrow) arrow.innerHTML = CHECK_SVG;
          setStatus('验证通过');
          setTip(elapsedText + '验证成功');
          launchConfetti();
          later(function () {
            piece.style.transition = '';
            slider.style.transition = '';
          }, 260);
        } else {
          fail('验证失败，请重试');
        }
      }).catch(function () {
        fail('验证服务不可用，请重试');
      });
    }

    function start(e) {
      if (!challenge || verified || loading || dragging) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      dragging = true;
      startX = e.clientX;
      dragStart = performance.now();
      root.classList.add('is-dragging');
      root.classList.remove('is-near');
      try { slider.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
      e.preventDefault();
    }

    function end() {
      if (!dragging) return;
      dragging = false;
      root.classList.remove('is-dragging');
      if (!challenge || verified) return;
      submit();
    }

    if (slider) {
      slider.addEventListener('pointerdown', start);
      slider.addEventListener('keydown', function (e) {
        if (!challenge || verified || loading) return;
        if (e.key === 'ArrowRight') { move(e.shiftKey ? 18 : 6); e.preventDefault(); }
        else if (e.key === 'ArrowLeft') { move(e.shiftKey ? -18 : -6); e.preventDefault(); }
        else if (e.key === 'Home') { currentX = 0; move(0); e.preventDefault(); }
        else if (e.key === 'End') { currentX = maxX(); move(0); e.preventDefault(); }
        else if (e.key === 'Enter' || e.key === ' ') {
          if (!dragStart) dragStart = performance.now();
          submit();
          e.preventDefault();
        }
      });
    }
    window.addEventListener('pointermove', function (e) {
      if (!dragging) return;
      var dx = e.clientX - startX;
      if (dx === 0) return;
      startX = e.clientX;
      move(dx);
    });
    window.addEventListener('pointerup', end);
    window.addEventListener('pointercancel', function () {
      if (!dragging) return;
      dragging = false;
      root.classList.remove('is-dragging');
      if (challenge && !verified) resetSlider(true);
    });

    if (refreshBtn) {
      refreshBtn.addEventListener('click', function () {
        if (loading) return;
        refreshBtn.classList.add('is-spinning');
        later(function () { refreshBtn.classList.remove('is-spinning'); }, 650);
        load();
      });
    }

    var resizeTimer = null;
    window.addEventListener('resize', function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(function () {
        if (!challenge) return;
        var origX = currentX / scale;
        applyLayout();
        currentX = Math.max(0, Math.min(maxX(), origX * scale));
        piece.style.left = currentX + 'px';
        slider.style.left = currentX + 'px';
        if (fill) fill.style.width = Math.min(stageWidth(), currentX + SLIDER_WIDTH / 2) + 'px';
      }, 150);
    });

    if (arrow) arrow.innerHTML = ARROW_SVG;
    load();
  }

  function initAll() {
    document.querySelectorAll('[data-captcha="1"]').forEach(init);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAll);
  else initAll();
})();
