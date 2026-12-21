/**
 * 认证上下文（acr）与认证方法（amr）常量。
 * 这些值会写入 ID Token，供 RP 判断本次登录是否经过二次验证。
 */
export const ACR_PASSWORD = 'urn:aurora-id:acr:password';
export const ACR_MFA = 'urn:aurora-id:acr:mfa';
export const ACR_VALUES_SUPPORTED = [ACR_PASSWORD, ACR_MFA];

export const AMR_PASSWORD = 'pwd';
export const AMR_OTP = 'otp';
export const AMR_RECOVERY = 'recovery-code';

/** 由认证方法推导 acr：包含 otp / 恢复码即视为多因素。 */
export function acrForAmr(amr = []) {
  const list = Array.isArray(amr) ? amr : [];
  return list.some((method) => method === AMR_OTP || method === AMR_RECOVERY) ? ACR_MFA : ACR_PASSWORD;
}

/** 规范化 amr 列表（去重、去空、限制长度为 4）。 */
export function normalizeAmr(amr) {
  const list = Array.isArray(amr) ? amr : [];
  return [...new Set(list.map((item) => String(item ?? '').trim()).filter(Boolean))].slice(0, 4);
}
