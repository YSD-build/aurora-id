export const SCOPE_DEFINITIONS = [
  { key: 'openid', title: '确认你的身份', description: '允许应用验证你的 Aurora ID 账户身份' },
  { key: 'email', title: '查看你的邮箱地址', description: '查看你的主要邮箱地址及其验证状态' },
  { key: 'profile', title: '查看你的基本资料', description: '查看你的姓名与头像' },
  { key: 'offline_access', title: '保持访问', description: '在你离开应用后继续访问你的数据（签发刷新令牌）' },
];

export const SUPPORTED_SCOPES = SCOPE_DEFINITIONS.map((item) => item.key);
export const DEFAULT_SCOPES = ['openid', 'email', 'profile'];

/** 把空格分隔的 scope 字符串解析成去重数组。 */
export function parseScopes(scopeText) {
  if (scopeText === undefined || scopeText === null) return [];
  return [...new Set(String(scopeText).split(/\s+/).filter(Boolean))];
}

/** 校验 scope 名称合法性（RFC 6749 允许的字符集）。 */
export function isValidScopeToken(scope) {
  return /^[\x21\x23-\x5B\x5D-\x7E]+$/.test(scope);
}

/** 过滤掉未知 scope 并保持顺序。 */
export function sanitizeScopes(scopes) {
  return [...new Set(scopes.filter((scope) => SUPPORTED_SCOPES.includes(scope)))];
}

/** 把 scope 列表转换为同意页展示项（不展示 openid 本身）。 */
export function describeScopes(scopes, options = {}) {
  return scopes
    .filter((scope) => options.includeOpenid || scope !== 'openid')
    .map((scope) => SCOPE_DEFINITIONS.find((item) => item.key === scope) ?? { key: scope, title: scope, description: '' });
}

export function scopeToString(scopes) {
  return scopes.join(' ');
}
