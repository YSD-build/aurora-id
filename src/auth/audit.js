export const AUDIT_LABELS = {
  'user.registered': '注册账户',
  'user.login': '登录成功',
  'user.login_failed': '登录失败',
  'user.logout': '退出登录',
  'oauth.authorize_allowed': '授权应用',
  'oauth.authorize_denied': '拒绝授权',
  'oauth.token_issued': '签发令牌',
  'oauth.refresh': '刷新令牌',
  'oauth.revoke': '撤销令牌',
  'oauth.refresh_reuse_detected': '检测到刷新令牌重放',
  'client.created': '创建应用',
  'client.updated': '更新应用',
  'client.secret_reset': '重置应用密钥',
  'client.deleted': '删除应用',
  'account.consent_revoked': '撤销应用授权',
  'account.email_verify_sent': '发送邮箱验证邮件',
  'account.email_verified': '邮箱验证成功',
  'account.password_reset_sent': '发送重置密码邮件',
  'account.password_reset': '重置密码',
  'account.session_revoked': '撤销会话',
  'account.sessions_revoked_all': '退出所有其他设备',
  'client.registered_dynamically': '动态注册应用',
  'client.claimed': '认领动态注册应用',
  'client.claim_failed': '认领应用失败',
  'admin.user_disabled': '管理员禁用用户',
  'admin.user_enabled': '管理员启用用户',
  'admin.user_forced_logout': '管理员强制下线',
  'admin.granted': '授予管理员',
  'admin.audit_exported': '导出审计日志',
  'admin.settings_updated': '修改系统设置',
  'user.new_device': '新设备登录',
  'user.register_captcha_failed': '注册验证码失败',
  'admin.revoked': '撤销管理员',
  'admin.client_disabled': '管理员禁用客户端',
  'admin.client_enabled': '管理员启用客户端',
  'logout.backchannel_sent': '发送 Back-Channel 登出通知',
  'logout.backchannel_failed': 'Back-Channel 登出通知失败',
  'oauth.introspect': '令牌自省',
  'oauth.client_credentials': '客户端凭证授权',
  'oauth.key_rotated': '签名密钥轮换',
  'captcha.verifier_created': '创建验证码验证器',
  'captcha.verifier_updated': '更新验证码验证器',
  'captcha.key_rotated': '轮换验证码密钥',
  'captcha.verifier_deleted': '删除验证码验证器',
  'account.mfa_setup_started': '开始设置二次验证',
  'account.mfa_enabled': '启用二次验证',
  'account.mfa_disabled': '关闭二次验证',
  'account.mfa_recovery_regenerated': '重新生成恢复码',
  'user.mfa_challenge': '要求两步验证',
  'user.mfa_verified': '两步验证通过',
  'user.mfa_failed': '两步验证失败',
};

export function recordAudit(store, entry) {
  const record = store.insert('auditLogs', {
    type: entry.type,
    userId: entry.userId ?? null,
    clientId: entry.clientId ?? null,
    ip: entry.ip ?? null,
    uaHash: entry.uaHash ?? null,
    detail: entry.detail ?? null,
    at: new Date().toISOString(),
  });
  const logs = store.collection('auditLogs');
  if (logs.length > 2000) logs.splice(0, logs.length - 2000);
  return record;
}

export function listAudits(store, filter = {}) {
  let items = store.collection('auditLogs');
  if (filter.userId) items = items.filter((item) => item.userId === filter.userId);
  if (filter.clientId) items = items.filter((item) => item.clientId === filter.clientId);
  if (filter.types) items = items.filter((item) => filter.types.includes(item.type));
  return items.slice().reverse().slice(0, filter.limit ?? 20);
}
