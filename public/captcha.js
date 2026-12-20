/**
 * Aurora 滑块验证码组件（原生 JS，零依赖）。
 * 用法：给容器加 data-captcha="1"，并设置 data-key-id / data-key-secret。
 * 组件会从 /captcha/challenge 拉取挑战，渲染图片与滑块，把结果写入隐藏字段：
 *   captcha_id / captcha_answer / captcha_secret（secret 由页面提供）。
 */
(function () {
  'use strict';

  async function init(root) {
    const keyId = root.getAttribute('data-key-id');
    const keySecret = root.getAttribute('data-key-secret');
    if (!keyId || !keySecret) return;
    const image = root.querySelector('[data-captcha-image]');
    const slider = root.querySelector('[data-captcha-slider]');
    const puzzle = root.querySelector('[data-captcha-puzzle]');
    const idInput = root.querySelector('[data-captcha-input-id]');
    const answerInput = root.querySelector('[data-captcha-input-answer]');

    let challenge = null;

    async function load() {
      root.classList.add('captcha-loading');
      try {
        const res = await fetch('/captcha/challenge?keyId=' + encodeURIComponent(keyId) + '&keySecret=' + encodeURIComponent(keySecret), { cache: 'no-store' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error_description || '验证码加载失败');
        if (data.bypass) {
          root.classList.add('captcha-bypassed');
          root.querySelector('[data-captcha-status]').textContent = '当前 IP 已免验证';
          if (idInput) idInput.value = '';
          if (answerInput) answerInput.value = 'bypass';
          return;
        }
        challenge = data;
        image.src = data.imageUrl;
        if (puzzle) {
          puzzle.style.width = data.sliderWidth + 'px';
          puzzle.style.height = '100%';
          puzzle.style.top = '0';
          puzzle.style.left = (data.puzzleX || 0) + 'px';
        }
        if (idInput) idInput.value = data.id;
        if (answerInput) answerInput.value = '';
        slider.style.left = '0px';
        slider.setAttribute('aria-valuenow', '0');
        root.querySelector('[data-captcha-status]').textContent = '';
        root.classList.remove('captcha-verified');
      } catch (error) {
        root.querySelector('[data-captcha-status]').textContent = error.message;
      } finally {
        root.classList.remove('captcha-loading');
      }
    }

    // 拖拽（鼠标 + 触摸）
    let dragging = false;
    let startX = 0;
    let currentX = 0;
    const maxX = () => (root.clientWidth || 320) - (challenge ? challenge.sliderWidth : 56);

    function move(dx) {
      if (!challenge) return;
      currentX = Math.max(0, Math.min(maxX(), currentX + dx));
      slider.style.left = currentX + 'px';
      slider.setAttribute('aria-valuenow', String(Math.round((currentX / maxX()) * 100)));
    }

    function end() {
      if (!dragging || !challenge) return;
      dragging = false;
      if (answerInput) answerInput.value = String(Math.round(currentX));
      root.querySelector('[data-captcha-status]').textContent = '已提交验证，请继续';
    }

    slider.addEventListener('mousedown', (e) => { dragging = true; startX = e.clientX; e.preventDefault(); });
    window.addEventListener('mousemove', (e) => { if (dragging) { move(e.clientX - startX); startX = e.clientX; } });
    window.addEventListener('mouseup', end);
    slider.addEventListener('touchstart', (e) => { dragging = true; startX = e.touches[0].clientX; e.preventDefault(); }, { passive: false });
    window.addEventListener('touchmove', (e) => { if (dragging) { move(e.touches[0].clientX - startX); startX = e.touches[0].clientX; } }, { passive: false });
    window.addEventListener('touchend', end);

    // 键盘可访问性
    slider.addEventListener('keydown', (e) => {
      if (!challenge) return;
      if (e.key === 'ArrowRight') { move(5); e.preventDefault(); }
      if (e.key === 'ArrowLeft') { move(-5); e.preventDefault(); }
      if (e.key === 'Enter' || e.key === ' ') { end(); e.preventDefault(); }
    });

    root.querySelector('[data-captcha-refresh]')?.addEventListener('click', load);
    load();
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('[data-captcha="1"]').forEach(init);
  });
})();
