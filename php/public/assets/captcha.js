/* ==========================================================================
 * Aurora 滑块拼图验证码组件（原生 JS，零依赖）
 * 流程：紧凑触发卡片（类似 Cloudflare Turnstile）→ 点击后环境检测（转圈）→ 放大展开拼图 →
 * 拖动滑块对齐缺口 → 验证通过后收起为“验证通过”卡片。
 * 外观布局与交互参考/改编自 AJ-Captcha（https://github.com/anji-plus/captcha，Apache-2.0）
 * 与 CaptchaLa 的“空间对位”滑块设计思路；由 Aurora ID 以原生 JS 重写并增加动效。
 * 详见 third_party/AJ-Captcha/NOTICE.md。
 *
 * 用法：容器 data-captcha="1" data-endpoint（默认 /captcha） data-state="idle"；
 * 通过后写入 #captcha-id / #captcha-answer（或容器内 [data-captcha-input-*]），随表单提交。
 * ========================================================================== */
(function () {
  'use strict';

  var PIECE_PATH = 'M 0 6 L 16 6 C 16 0 40 0 40 6 L 56 6 L 56 20 C 50 20 50 44 56 44 L 56 56 L 0 56 L 0 44 C 6 44 6 20 0 20 Z';
  var PIECE_SIZE = 56;
  var PIECE_SCALE = 1;
  var SLIDER_WIDTH = 56;
  var ARROW_SVG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';
  var CHECK_SVG = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path data-draw d="M5 12.5l4.2 4.2L19 7"/></svg>';
  var CROSS_SVG = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>';
  var CONFETTI_COLORS = ['#1a73e8', '#fbbc04', '#1e8e3e', '#d93025', '#9334e6', '#00acc1', '#ff7043'];
  var DETECT_STEPS = ['正在检测浏览器环境…', '正在检查网络连接…', '正在准备安全验证…'];
  var DETECT_STEP_MS = 280;
  var IDLE_TEXT = '请完成安全验证';
  var ICON_LABELS = { triangle: '三角形', circle: '圆形', square: '方形', star: '星形', heart: '心形', diamond: '菱形' };
  var ICON_SVGS = {
    triangle: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3l10 18H2z"/></svg>',
    circle: '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/></svg>',
    square: '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="16" height="16" rx="2.5"/></svg>',
    star: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2l3 6.6 7.2.8-5.4 4.8 1.5 7-6.3-3.7L5.7 21l1.5-7L1.8 9.4 9 8.6z"/></svg>',
    heart: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 21s-8-5.1-8-11a4.5 4.5 0 018-2.8A4.5 4.5 0 0120 10c0 5.9-8 11-8 11z"/></svg>',
    diamond: '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2l8 10-8 10-8-10z"/></svg>'
  };
  function itemLabel(data, index) {
    if (!data) return '';
    if (data.type === 'icon') {
      var icon = data.icons && data.icons[index];
      return icon ? (ICON_LABELS[icon.icon] || icon.icon) : '';
    }
    var c = data.chars && data.chars[index];
    return c ? c.char : '';
  }

  function wait(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function svgMask(x, y, w, h) {
    return '<svg viewBox="0 0 ' + w + ' ' + h + '" preserveAspectRatio="none" xmlns="http://www.w3.org/2000/svg">' +
      '<path class="captcha-hole" d="' + PIECE_PATH + '" transform="translate(' + x + ',' + y + ') scale(' + PIECE_SCALE + ')" fill="rgba(8, 12, 20, .55)" stroke="rgba(255, 255, 255, .85)" stroke-width="2.2" stroke-linejoin="round"/>' +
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

  /** 轻量环境探测（教学演示：仅用于展示检测过程，不阻断自动化/无障碍访问）。 */
  function probeEnvironment() {
    var checks = {};
    try { checks.secure = window.isSecureContext !== false; } catch (e) { checks.secure = false; }
    try { checks.crypto = Boolean(window.crypto && window.crypto.subtle); } catch (e) { checks.crypto = false; }
    try { checks.pointer = 'PointerEvent' in window; } catch (e) { checks.pointer = false; }
    try { checks.canvas = Boolean(document.createElement('canvas').getContext); } catch (e) { checks.canvas = false; }
    return checks;
  }

  function init(root) {
    var endpoint = root.getAttribute('data-endpoint') || '/captcha';
    var keyId = root.getAttribute('data-key-id') || '';
    var clientId = root.getAttribute('data-client-id') || '';
    var trigger = root.querySelector('[data-captcha-trigger]');
    var idleTextEl = root.querySelector('[data-captcha-text-idle]');
    var detectTextEl = root.querySelector('[data-captcha-text-detect]');
    var image = root.querySelector('[data-captcha-image]');
    var stage = root.querySelector('[data-captcha-stage]');
    var maskEl = root.querySelector('[data-captcha-mask]');
    var holeImg = root.querySelector('[data-captcha-hole-image]');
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
    var titleEl = root.querySelector('.captcha-text-challenge');
    var defaultTitle = titleEl ? titleEl.textContent : '';
    var mathBox = null;
    var mathQuestionEl = null;
    var mathInput = null;
    var mathMsg = null;

    function ensureMathBox() {
      if (mathBox) return;
      mathBox = root.querySelector('.captcha-math');
      if (!mathBox) {
        mathBox = document.createElement('div');
        mathBox.className = 'captcha-math';
        mathBox.innerHTML = '<div class="captcha-math-question" data-captcha-math-question></div>' +
          '<div class="captcha-math-row"><input class="captcha-math-input" data-captcha-math-input type="text" inputmode="numeric" autocomplete="off" maxlength="3" placeholder="输入答案" aria-label="输入计算结果"><button type="button" class="captcha-math-btn" data-captcha-math-submit>验证</button></div>' +
          '<p class="captcha-math-msg" data-captcha-math-msg></p>';
        stage.parentNode.appendChild(mathBox);
      }
      mathQuestionEl = mathBox.querySelector('[data-captcha-math-question]');
      mathInput = mathBox.querySelector('[data-captcha-math-input]');
      mathMsg = mathBox.querySelector('[data-captcha-math-msg]');
      if (mathInput) {
        mathInput.addEventListener('keydown', function (e) {
          if (e.key === 'Enter') { e.preventDefault(); submitMath(); }
        });
      }
      var submitBtn = mathBox.querySelector('[data-captcha-math-submit]');
      if (submitBtn) submitBtn.addEventListener('click', function (e) { e.preventDefault(); submitMath(); });
    }

    function submitMath() {
      if (!challenge || challenge.type !== 'math' || verified || busy) return;
      var raw = mathInput ? String(mathInput.value).trim() : '';
      if (!/^-?[0-9]+$/.test(raw)) {
        if (mathMsg) mathMsg.textContent = '请输入数字答案';
        if (mathInput) mathInput.focus();
        return;
      }
      if (answerInput) answerInput.value = raw;
      root.classList.remove('is-near', 'is-error');
      root.classList.add('is-verifying');
      setStatus('正在验证…');
      setTitle('正在验证…');
      setTip('正在验证…');
      fetch(endpoint + '/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: challenge.id, answer: Number(raw), keyId: keyId || undefined }),
      }).then(function (res) {
        return res.json().catch(function () { return {}; });
      }).then(function (data) {
        if (data && data.ok) onVerified('', null);
        else {
          if (mathMsg) mathMsg.textContent = '验证失败，请重试';
          fail('验证失败，请重试');
        }
      }).catch(function () {
        if (mathMsg) mathMsg.textContent = '验证服务不可用，请重试';
        fail('验证服务不可用，请重试');
      });
    }

    var state = 'idle';
    var challenge = null;
    var dragging = false;
    var startX = 0;
    var currentX = 0;
    var scale = 1;
    var verified = false;
    var busy = false;
    var dragStart = 0;
    var timers = [];
    var clickPoints = [];
    var clickLayer = null;

    function later(fn, ms) {
      var id = setTimeout(fn, ms);
      timers.push(id);
      return id;
    }
    function clearTimers() {
      timers.forEach(function (id) { clearTimeout(id); });
      timers = [];
    }
    function setState(next) {
      state = next;
      root.setAttribute('data-state', next);
      if (trigger) trigger.tabIndex = next === 'idle' ? 0 : -1;
      if (trigger) trigger.setAttribute('aria-disabled', next === 'idle' ? 'false' : 'true');
    }
    function setStatus(text) {
      if (statusEl) statusEl.textContent = text;
    }
    function setTitle(text) {
      if (titleEl) titleEl.textContent = text;
    }
    function setTip(text) {
      if (tipEl) tipEl.textContent = text || '';
    }
    function stageWidth() {
      return stage.clientWidth || (challenge && challenge.width) || 320;
    }
    function pieceDisplaySize() {
      return PIECE_SIZE * PIECE_SCALE * scale;
    }
    /** 滑块最大位移：按原图坐标系（challenge.width）换算，保证「拖动距离 / 总量 * 原图宽度 = 缺口 x」。 */
    function maxX() {
      if (!challenge) return 0;
      var w = challenge.width || 320;
      var maxOrig = Math.max(0, w - PIECE_SIZE);
      return Math.max(0, maxOrig * scale);
    }

    function applyLayout() {
      if (!challenge) return;
      var w = challenge.width || 320;
      scale = stageWidth() / w;
      piece.style.width = PIECE_SIZE + 'px';
      piece.style.height = PIECE_SIZE + 'px';
      piece.style.transform = 'scale(' + (PIECE_SCALE * scale) + ')';
      piece.style.top = ((challenge.mode === 'image' ? challenge.pieceY : challenge.puzzleY) || 0) * scale + 'px';
      piece.style.left = currentX + 'px';
    }

    /** 保持“原图坐标”不变，按当前舞台宽度重新布局（展开动画/窗口缩放后调用）。 */
    function syncLayout() {
      if (!challenge) return;
      var origX = scale > 0 ? currentX / scale : 0;
      applyLayout();
      currentX = Math.max(0, Math.min(maxX(), origX * scale));
      piece.style.left = currentX + 'px';
      if (slider) slider.style.left = currentX + 'px';
      if (fill) fill.style.width = Math.min(stageWidth(), currentX + SLIDER_WIDTH / 2) + 'px';
    }

    function resetSlider(animate) {
      currentX = 0;
      if (challenge && challenge.type === 'rotate' && image) {
        image.style.transition = animate ? 'transform .34s cubic-bezier(.2,.8,.2,1)' : '';
        image.style.transform = 'rotate(' + (challenge.angle || 0) + 'deg)';
        if (animate) later(function () { if (image) image.style.transition = ''; }, 380);
      }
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
      root.classList.remove('is-click-mode', 'is-icon-mode', 'is-rotate-mode', 'is-math-mode');
      if (image) {
        image.style.transform = '';
        image.style.transition = '';
        if (challenge.imageUrl) image.src = challenge.imageUrl;
      }

      if (challenge.type === 'math') {
        // 算术验证：显示算式与输入框，隐藏拼图舞台
        root.classList.add('is-math-mode');
        ensureMathBox();
        if (maskEl) maskEl.innerHTML = '';
        if (holeImg) holeImg.hidden = true;
        if (clickLayer) { clickLayer.remove(); clickLayer = null; }
        if (mathQuestionEl) mathQuestionEl.textContent = challenge.question + ' = ?';
        if (mathInput) { mathInput.value = ''; mathInput.disabled = false; }
        if (mathMsg) mathMsg.textContent = '';
        if (idInput) idInput.value = challenge.id;
        if (answerInput) answerInput.value = '';
        setStatus('请计算：' + challenge.question);
        setTitle('请计算：' + challenge.question + ' = ?');
        setTip('');
        root.classList.add('is-new');
        later(function () { root.classList.remove('is-new'); }, 450);
        later(function () { try { if (mathInput) mathInput.focus({ preventScroll: true }); } catch (e) { /* ignore */ } }, 420);
        return;
      }

      if (challenge.type === 'rotate') {
        // 旋转验证：圆形图片按随机角度旋转，拖动滑块把图片转正
        root.classList.add('is-rotate-mode');
        if (maskEl) maskEl.innerHTML = '';
        if (holeImg) holeImg.hidden = true;
        if (clickLayer) { clickLayer.remove(); clickLayer = null; }
        stage.querySelectorAll('.captcha-click-dot').forEach(function (dot) { dot.remove(); });
        if (image) image.style.transform = 'rotate(' + (challenge.angle || 0) + 'deg)';
        if (idInput) idInput.value = challenge.id;
        if (answerInput) answerInput.value = '';
        setStatus('拖动滑块将图片转正');
        setTitle('拖动滑块将图片转正');
        setTip('');
        applyLayout();
        resetSlider(false);
        root.classList.add('is-new');
        later(function () { root.classList.remove('is-new'); }, 450);
        return;
      }

      if (challenge.type === 'click' || challenge.type === 'icon') {
        // 文字点选 / 图标点选：在图片上叠加目标项与干扰项，用户按提示顺序点击目标
        var isIcon = challenge.type === 'icon';
        var items = isIcon ? (challenge.icons || []) : (challenge.chars || []);
        root.classList.add(isIcon ? 'is-icon-mode' : 'is-click-mode');
        clickPoints = [];
        if (maskEl) maskEl.innerHTML = '';
        if (holeImg) holeImg.hidden = true;
        if (clickLayer) clickLayer.remove();
        stage.querySelectorAll('.captcha-click-dot').forEach(function (dot) { dot.remove(); });
        clickLayer = document.createElement('div');
        clickLayer.className = 'captcha-click-layer';
        items.forEach(function (c) {
          var span = document.createElement('span');
          span.className = 'captcha-click-char' + (isIcon ? ' captcha-click-icon' : '');
          if (isIcon) {
            span.innerHTML = (ICON_SVGS[c.icon] || '').replace('<svg ', '<svg width="' + (c.size || 30) + '" height="' + (c.size || 30) + '" ');
            span.style.color = c.color || '#ffe082';
          } else {
            span.textContent = c.char;
            if (c.color) span.style.color = c.color;
            if (c.size) span.style.fontSize = c.size + 'px';
          }
          span.style.left = (c.x / challenge.width * 100) + '%';
          span.style.top = (c.y / challenge.height * 100) + '%';
          span.style.width = (challenge.charWidth / challenge.width * 100) + '%';
          span.style.height = (challenge.charHeight / challenge.height * 100) + '%';
          if (c.rotate) span.style.transform = 'rotate(' + c.rotate + 'deg)';
          clickLayer.appendChild(span);
        });
        stage.appendChild(clickLayer);
        if (idInput) idInput.value = challenge.id;
        if (answerInput) answerInput.value = '';
        var orderText = challenge.sequence.map(function (i) { return itemLabel(challenge, i); }).join(' → ');
        setStatus('请依次点击：' + orderText);
        setTitle('请依次点击：' + orderText);
        setTip('');
        root.classList.add('is-new');
        later(function () { root.classList.remove('is-new'); }, 450);
        return;
      }

      root.classList.remove('is-click-mode', 'is-icon-mode');
      setTitle(defaultTitle);

      if (challenge.mode === 'image') {
        // 服务端裁剪模式：缺口遮罩与拼图块均为图片，前端不持有缺口坐标
        root.classList.add('is-image-mode');
        if (maskEl) maskEl.innerHTML = '';
        if (holeImg) { holeImg.src = challenge.holeImage; holeImg.hidden = false; }
        if (pieceInner) {
          pieceInner.style.clipPath = 'none';
          pieceInner.style.webkitClipPath = 'none';
          pieceInner.style.backgroundImage = 'url("' + challenge.pieceImage + '")';
          pieceInner.style.backgroundSize = '100% 100%';
          pieceInner.style.backgroundPosition = '0 0';
        }
      } else {
        // 兼容模式（自定义图片 URL 等）：前端遮罩 + 坐标渲染
        root.classList.remove('is-image-mode');
        if (holeImg) { holeImg.hidden = true; holeImg.removeAttribute('src'); }
        if (maskEl) maskEl.innerHTML = svgMask(challenge.puzzleX || 0, challenge.puzzleY || 0, challenge.width || 320, challenge.height || 160);
        if (pieceInner) {
          pieceInner.style.clipPath = '';
          pieceInner.style.webkitClipPath = '';
          pieceInner.style.backgroundImage = 'url("' + challenge.imageUrl + '")';
          pieceInner.style.backgroundSize = (challenge.width || 320) + 'px ' + (challenge.height || 160) + 'px';
          pieceInner.style.backgroundPosition = '-' + (challenge.puzzleX || 0) + 'px -' + (challenge.puzzleY || 0) + 'px';
        }
      }
      applyLayout();
      if (idInput) idInput.value = challenge.id;
      if (answerInput) answerInput.value = '';
      setStatus('向右拖动滑块完成拼图');
      resetSlider(false);
      setTip('');
      root.classList.add('is-new');
      later(function () { root.classList.remove('is-new'); }, 450);
    }

    async function fetchChallenge() {
      var challengeUrl = endpoint + '/challenge';
      if (keyId) {
        challengeUrl += (challengeUrl.indexOf('?') >= 0 ? '&' : '?') + 'keyId=' + encodeURIComponent(keyId);
        if (clientId) challengeUrl += '&clientId=' + encodeURIComponent(clientId);
      }
      var res = await fetch(challengeUrl, { cache: 'no-store', headers: { Accept: 'application/json' } });
      var data = await res.json().catch(function () { return {}; });
      if (!res.ok || data.error) throw new Error((data && data.error_description) || '验证码加载失败');
      return data;
    }

    /** 点击触发卡片：先做环境检测（转圈 + 步骤文案），随后放大展开验证码。 */
    async function beginDetection() {
      if (state !== 'idle' || busy) return;
      busy = true;
      clearTimers();
      if (idleTextEl) idleTextEl.classList.remove('captcha-text-error');
      setState('detecting');
      probeEnvironment();
      setStatus('正在检测浏览器环境…');
      var challengePromise = fetchChallenge();
      challengePromise.catch(function () {});
      try {
        for (var i = 0; i < DETECT_STEPS.length; i++) {
          if (state !== 'detecting') { busy = false; return; }
          if (detectTextEl) detectTextEl.textContent = DETECT_STEPS[i];
          setStatus(DETECT_STEPS[i]);
          await wait(DETECT_STEP_MS);
        }
        var data = await challengePromise;
        if (state !== 'detecting') { busy = false; return; }
        if (data.bypass) {
          verified = true;
          if (idInput) idInput.value = '';
          if (answerInput) answerInput.value = 'bypass';
          setStatus('当前 IP 已免验证');
          busy = false;
          setState('success');
          return;
        }
        challenge = data;
        if (data.imageUrl) await preload(data.imageUrl);
        if (state !== 'detecting') { busy = false; return; }
        render();
        setState('challenge');
        busy = false;
        later(syncLayout, 120);
        later(syncLayout, 480);
      } catch (error) {
        busy = false;
        setState('idle');
        if (idleTextEl) {
          idleTextEl.textContent = (error && error.message && error.message.length <= 20) ? error.message : '加载失败，点击重试';
          idleTextEl.classList.add('captcha-text-error');
        }
        setStatus('验证码加载失败，请点击重试');
      }
    }

    /** 验证失败或点击刷新后：获取新挑战，保持展开状态。 */
    async function refreshChallenge() {
      if (busy) return;
      busy = true;
      clearTimers();
      verified = false;
      challenge = null;
      if (idInput) idInput.value = '';
      if (answerInput) answerInput.value = '';
      root.classList.remove('is-success', 'is-error', 'is-verifying', 'is-near', 'is-dragging');
      root.classList.add('is-loading');
      setTip('');
      setStatus('安全验证加载中…');
      try {
        var data = await fetchChallenge();
        if (data.bypass) {
          verified = true;
          if (answerInput) answerInput.value = 'bypass';
          setStatus('当前 IP 已免验证');
          busy = false;
          root.classList.remove('is-loading');
          setState('success');
          return;
        }
        challenge = data;
        if (data.imageUrl) await preload(data.imageUrl);
        render();
        root.classList.remove('is-loading');
        syncLayout();
        busy = false;
      } catch (error) {
        root.classList.remove('is-loading');
        setStatus((error && error.message) || '验证码加载失败');
        setTip('验证码加载失败，请点击刷新重试');
        root.classList.add('is-error');
        later(function () { root.classList.remove('is-error'); }, 2200);
        busy = false;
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
      if (challenge.type === 'rotate' && image) {
        var angleNow = (challenge.angle || 0) + (limit > 0 ? currentX / limit * 360 : 0);
        image.style.transform = 'rotate(' + angleNow + 'deg)';
      }
      if (challenge.mode === 'legacy' && challenge.puzzleX != null) {
        var near = Math.abs(currentX / scale - challenge.puzzleX) <= (challenge.tolerance || 8);
        root.classList.toggle('is-near', near && currentX > 4);
      } else {
        root.classList.remove('is-near');
      }
    }

    function fail(message) {
      root.classList.remove('is-verifying', 'is-near');
      root.classList.add('is-error');
      setStatus(message);
      if (challenge) setTitle(message);
      if (challenge && challenge.type === 'math' && mathMsg) mathMsg.textContent = message;
      setTip(message);
      if (arrow) arrow.innerHTML = CROSS_SVG;
      if (answerInput) answerInput.value = '';
      later(function () { resetSlider(true); }, 650);
      later(function () {
        root.classList.remove('is-error');
        if (arrow) arrow.innerHTML = ARROW_SVG;
        if (state === 'challenge') refreshChallenge();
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

    function onVerified(elapsedText, targetX) {
      verified = true;
      root.classList.remove('is-verifying');
      root.classList.add('is-success');
      if (challenge && challenge.type === 'rotate' && image) {
        image.style.transition = 'transform .3s cubic-bezier(.2,.8,.2,1)';
        image.style.transform = 'rotate(0deg)';
      }
      var originX = targetX != null ? targetX : (challenge.puzzleX || 0);
      var targetLeft = originX * scale;
      piece.style.transition = 'left .2s cubic-bezier(.2,.8,.2,1)';
      piece.style.left = targetLeft + 'px';
      slider.style.transition = 'left .2s cubic-bezier(.2,.8,.2,1)';
      slider.style.left = targetLeft + 'px';
      if (fill) fill.style.width = Math.min(stageWidth(), targetLeft + SLIDER_WIDTH / 2) + 'px';
      if (arrow) arrow.innerHTML = CHECK_SVG;
      setStatus('验证通过');
      setTitle('验证通过');
      setTip(elapsedText + '验证成功');
      launchConfetti();
      later(function () {
        piece.style.transition = '';
        slider.style.transition = '';
      }, 260);
      // 停留片刻展示成功反馈，然后收起面板为“验证通过”紧凑卡片
      later(function () {
        if (state !== 'challenge') return;
        root.classList.remove('is-success', 'is-near', 'is-dragging');
        setState('success');
        setStatus('验证通过');
      }, 1100);
    }

    function submit() {
      if (!challenge || verified || busy) return;
      if (state !== 'challenge') return;
      var isRotate = challenge.type === 'rotate';
      var answer;
      if (isRotate) {
        var max = maxX();
        answer = Math.round((max > 0 ? currentX / max : 0) * 360);
        if (currentX < 3) {
          setStatus('请拖动滑块将图片转正');
          setTitle('请拖动滑块将图片转正');
          resetSlider(true);
          return;
        }
      } else {
        answer = Math.round(currentX / scale);
        if (currentX < 3) {
          setStatus('请拖动滑块完成拼图');
          resetSlider(true);
          return;
        }
      }
      if (answerInput) answerInput.value = String(answer);
      var elapsed = dragStart ? (performance.now() - dragStart) / 1000 : 0;
      var elapsedText = elapsed > 0 && elapsed < 30 ? elapsed.toFixed(2) + 's ' : '';
      root.classList.remove('is-near', 'is-error');
      root.classList.add('is-verifying');
      setStatus('正在验证…');
      if (isRotate) setTitle('正在验证…');
      setTip('正在验证…');
      fetch(endpoint + '/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: challenge.id, answer: answer, keyId: keyId || undefined }),
      }).then(function (res) {
        return res.json().catch(function () { return {}; });
      }).then(function (data) {
        if (data && data.ok) onVerified(elapsedText, data.targetX);
        else fail('验证失败，请重试');
      }).catch(function () {
        fail('验证服务不可用，请重试');
      });
    }

    function submitClick() {
      if (!challenge || verified || busy) return;
      root.classList.remove('is-near', 'is-error');
      root.classList.add('is-verifying');
      setStatus('正在验证…');
      setTitle('正在验证…');
      setTip('正在验证…');
      var answer = clickPoints.slice();
      if (answerInput) answerInput.value = JSON.stringify(answer);
      fetch(endpoint + '/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id: challenge.id, answer: answer, keyId: keyId || undefined }),
      }).then(function (res) {
        return res.json().catch(function () { return {}; });
      }).then(function (data) {
        if (data && data.ok) onVerified('', null);
        else fail('验证失败，请重试');
      }).catch(function () {
        fail('验证服务不可用，请重试');
      });
    }

    if (stage) {
      stage.addEventListener('click', function (e) {
        if (!challenge || (challenge.type !== 'click' && challenge.type !== 'icon') || state !== 'challenge' || verified || busy) return;
        var rect = stage.getBoundingClientRect();
        if (!rect.width || !rect.height) return;
        var px = Math.round((e.clientX - rect.left) / rect.width * challenge.width);
        var py = Math.round((e.clientY - rect.top) / rect.height * challenge.height);
        clickPoints.push([px, py]);
        var dot = document.createElement('span');
        dot.className = 'captcha-click-dot';
        dot.style.left = ((e.clientX - rect.left) / rect.width * 100) + '%';
        dot.style.top = ((e.clientY - rect.top) / rect.height * 100) + '%';
        dot.textContent = String(clickPoints.length);
        stage.appendChild(dot);
        var remaining = challenge.sequence.length - clickPoints.length;
        if (remaining > 0) {
          var leftChars = challenge.sequence.slice(clickPoints.length).map(function (i) { return itemLabel(challenge, i); }).join(' → ');
          var unit = challenge.type === 'icon' ? '个图标' : '个字符';
          var hint = '还需点击 ' + remaining + ' ' + unit + '：' + leftChars;
          setStatus(hint);
          setTitle(hint);
        } else {
          submitClick();
        }
      });
    }

    function start(e) {
      if (state !== 'challenge' || !challenge || verified || busy || dragging) return;
      if (challenge.type === 'click' || challenge.type === 'icon' || challenge.type === 'math') return;
      if (root.classList.contains('is-loading')) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      syncLayout();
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

    // 触发卡片交互
    if (trigger) {
      trigger.addEventListener('click', function (e) {
        if (e.target && e.target.closest && e.target.closest('[data-captcha-refresh]')) return;
        if (state === 'idle') beginDetection();
      });
      trigger.addEventListener('keydown', function (e) {
        if (state !== 'idle') return;
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          beginDetection();
        }
      });
    }

    if (refreshBtn) {
      refreshBtn.addEventListener('click', function (e) {
        e.stopPropagation();
        if (state !== 'challenge' || busy) return;
        refreshBtn.classList.add('is-spinning');
        later(function () { refreshBtn.classList.remove('is-spinning'); }, 650);
        refreshChallenge();
      });
    }

    if (slider) {
      slider.addEventListener('pointerdown', start);
      slider.addEventListener('keydown', function (e) {
        if (state !== 'challenge' || !challenge || verified || busy) return;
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

    var resizeTimer = null;
    window.addEventListener('resize', function () {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(syncLayout, 150);
    });

    if (arrow) arrow.innerHTML = ARROW_SVG;
    if (idleTextEl) idleTextEl.textContent = IDLE_TEXT;
    setState('idle');
    setStatus(IDLE_TEXT);
    if (answerInput) answerInput.value = '';
    if (idInput) idInput.value = '';
  }

  function initAll() {
    document.querySelectorAll('[data-captcha="1"]').forEach(init);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', initAll);
  else initAll();
})();