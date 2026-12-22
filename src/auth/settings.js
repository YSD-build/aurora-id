/**
 * 系统级设置（存储在 Store 的 settings 集合，id = 'system'）。
 * 目前包含：
 *  - requireMfa：管理员开启后，未绑定 MFA 的用户登录后必须先完成 MFA 设置
 */
export const DEFAULT_SETTINGS = {
  requireMfa: false,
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
  };
  if (store.get('settings', 'system')) store.update('settings', 'system', next);
  else store.insert('settings', { id: 'system', ...next });
  return next;
}
