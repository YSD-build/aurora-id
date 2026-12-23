/**
 * 系统级设置（存储在 Store 的 settings 集合，id = 'system'）。
 * 目前包含：
 *  - requireMfa：管理员开启后，未绑定 MFA 的用户登录后必须先完成 MFA 设置
 */
export const DEFAULT_SETTINGS = {
  requireMfa: false,
  // 主站登录验证码策略：null 表示跟随配置（LOGIN_CAPTCHA_MODE，默认 always）
  loginCaptchaMode: null,
  // 主站系统验证器的题型与难度（null 表示跟随验证器自身设置）
  systemVerifierType: null,
  systemVerifierDifficulty: null,
};

export function getSettings(store) {
  const record = store.get('settings', 'system');
  return { ...DEFAULT_SETTINGS, ...(record ?? {}) };
}

export function updateSettings(store, patch = {}) {
  const current = getSettings(store);
  const next = {
    ...current,
    ...('requireMfa' in patch ? { requireMfa: Boolean(patch.requireMfa) } : {}),
    ...('loginCaptchaMode' in patch ? { loginCaptchaMode: ['always', 'after_failures', 'off'].includes(patch.loginCaptchaMode) ? patch.loginCaptchaMode : null } : {}),
    ...('systemVerifierType' in patch ? { systemVerifierType: ['slider', 'click', 'rotate', 'math', 'icon'].includes(patch.systemVerifierType) ? patch.systemVerifierType : null } : {}),
    ...('systemVerifierDifficulty' in patch ? {
      systemVerifierDifficulty: patch.systemVerifierDifficulty === null || patch.systemVerifierDifficulty === ''
        ? null
        : (Number.isFinite(Number(patch.systemVerifierDifficulty)) ? Math.min(5, Math.max(1, Math.floor(Number(patch.systemVerifierDifficulty)))) : null),
    } : {}),
  };
  if (store.get('settings', 'system')) store.update('settings', 'system', next);
  else store.insert('settings', { id: 'system', ...next });
  return next;
}
