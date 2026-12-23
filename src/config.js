import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const ROOT_DIR = path.resolve(__dirname, '..');
export const VIEWS_DIR = path.join(ROOT_DIR, 'src', 'views');
export const PUBLIC_DIR = path.join(ROOT_DIR, 'public');

function toInt(value, fallback) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : fallback;
}

/**
 * 加载配置。环境变量与显式覆盖都受支持，显式覆盖优先。
 */
export function loadConfig(env = process.env, overrides = {}) {
  const port = overrides.port ?? toInt(env.PORT, 4000);
  const host = overrides.host ?? env.HOST ?? '127.0.0.1';
  const issuer = String(overrides.issuer ?? env.ISSUER ?? `http://localhost:${port}`).replace(/\/+$/, '');
  const dataDir = overrides.dataDir ?? env.DATA_DIR ?? path.join(ROOT_DIR, 'data');
  const sessionTtlSeconds = toInt(overrides.sessionTtlSeconds ?? env.SESSION_TTL_SECONDS, 30 * 24 * 3600);
  const authCodeTtlSeconds = toInt(overrides.authCodeTtlSeconds ?? env.AUTH_CODE_TTL_SECONDS, 300);
  const accessTokenTtlSeconds = toInt(overrides.accessTokenTtlSeconds ?? env.ACCESS_TOKEN_TTL_SECONDS, 3600);
  const idTokenTtlSeconds = toInt(overrides.idTokenTtlSeconds ?? env.ID_TOKEN_TTL_SECONDS, 3600);
  const refreshTokenTtlSeconds = toInt(overrides.refreshTokenTtlSeconds ?? env.REFRESH_TOKEN_TTL_SECONDS, 30 * 24 * 3600);
  const authRequestTtlSeconds = toInt(overrides.authRequestTtlSeconds ?? env.AUTH_REQUEST_TTL_SECONDS, 600);
  const cookieSecure = overrides.cookieSecure ?? (String(env.COOKIE_SECURE ?? '') === '1' || issuer.startsWith('https://'));
  const logLevel = overrides.logLevel ?? env.LOG_LEVEL ?? 'info';
  // 部署在反向代理之后时，从 X-Real-IP / X-Forwarded-For 取客户端 IP（用于审计与登录限流）
  const trustProxy = overrides.trustProxy ?? String(env.TRUST_PROXY ?? '') === '1';
  // 示例 RP 对外的基地址：本机开发默认 http://localhost:4100，公网部署时由 PUBLIC_RP_URL 指定
  const publicRpUrl = String(overrides.publicRpUrl ?? env.PUBLIC_RP_URL ?? 'http://localhost:4100').replace(/\/+$/, '');
  // 测试应用（examples/test-app）对外的基地址：本机默认 http://localhost:4200，公网部署时由 PUBLIC_TEST_APP_URL 指定
  const publicTestAppUrl = String(overrides.publicTestAppUrl ?? env.PUBLIC_TEST_APP_URL ?? 'http://localhost:4200').replace(/\/+$/, '');
  const loginMaxFailures = toInt(overrides.loginMaxFailures ?? env.LOGIN_MAX_FAILURES, 15);
  const loginWindowSeconds = toInt(overrides.loginWindowSeconds ?? env.LOGIN_WINDOW_SECONDS, 600);
  // 同一 IP 登录失败达到该次数后，后续登录需先完成滑块安全验证（<=0 关闭）
  const loginCaptchaAfter = toInt(overrides.loginCaptchaAfter ?? env.LOGIN_CAPTCHA_AFTER, 3);
  // 主站登录验证码策略：always（始终要求）| after_failures（连续失败后）| off（关闭）
  const loginCaptchaModeRaw = String(overrides.loginCaptchaMode ?? env.LOGIN_CAPTCHA_MODE ?? 'always').toLowerCase();
  const loginCaptchaMode = ['always', 'after_failures', 'off'].includes(loginCaptchaModeRaw) ? loginCaptchaModeRaw : 'always';
  // CORS 白名单（逗号分隔 Origin）；为空则不启用 CORS 中间件
  const corsOrigins = overrides.corsOrigins ?? String(env.CORS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  // 客户端密钥轮换宽限期（秒）
  const secretGraceSeconds = toInt(overrides.secretGraceSeconds ?? env.SECRET_GRACE_SECONDS, 600);
  // SMTP 邮件配置（未设置 SMTP_HOST 时使用 console 日志发送器）
  const smtp = {
    host: String(overrides.smtpHost ?? env.SMTP_HOST ?? ''),
    port: toInt(overrides.smtpPort ?? env.SMTP_PORT, 587),
    secure: String(overrides.smtpSecure ?? env.SMTP_SECURE ?? '0') === '1',
    user: String(overrides.smtpUser ?? env.SMTP_USER ?? ''),
    pass: String(overrides.smtpPass ?? env.SMTP_PASS ?? ''),
    from: String(overrides.smtpFrom ?? env.SMTP_FROM ?? 'Aurora ID <no-reply@localhost>'),
    rejectUnauthorized: String(overrides.smtpTlsRejectUnauthorized ?? env.SMTP_TLS_REJECT_UNAUTHORIZED ?? '1') !== '0',
  };
  // 会话绑定 UA 指纹（默认开启）；`SESSION_BIND_UA=0` 可关闭
  const sessionBindUserAgent = String(overrides.sessionBindUserAgent ?? env.SESSION_BIND_UA ?? '1') !== '0';
  // MFA 密钥加密主密钥（可选，默认自动生成到 data/.mfa-key）；生产环境建议用环境变量注入
  const mfaEncryptionKey = String(overrides.mfaEncryptionKey ?? env.MFA_ENCRYPTION_KEY ?? '');
  // 管理员邮箱列表（逗号分隔）：登录这些账户可获得管理后台 /admin 权限
  const adminEmails = (overrides.adminEmails ?? String(env.ADMIN_EMAILS ?? '').split(','))
    .map((item) => String(item).trim().toLowerCase())
    .filter(Boolean);
  // 开源署名：用于页面页脚的"原作者 / 原始仓库"信息（二改与分发须保留，见 LICENSE / NOTICE）。
  // 发布前运行 scripts/set-attribution.sh <你的GitHub用户名> 把占位符 YSD-build 替换为真实信息。
  const author = String(overrides.author ?? env.AUTHOR_NAME ?? 'YSD-build');
  const repoUrl = String(overrides.repoUrl ?? env.REPO_URL ?? 'https://github.com/YSD-build/aurora-id').replace(/\/+$/, '');

  return {
    port,
    host,
    issuer,
    dataDir,
    sessionTtlSeconds,
    authCodeTtlSeconds,
    accessTokenTtlSeconds,
    idTokenTtlSeconds,
    refreshTokenTtlSeconds,
    authRequestTtlSeconds,
    cookieSecure,
    trustProxy,
    publicRpUrl,
    publicTestAppUrl,
    loginMaxFailures,
    loginWindowSeconds,
    loginCaptchaAfter,
    loginCaptchaMode,
    adminEmails: adminEmails.length ? adminEmails : [String(env.DEMO_EMAIL || 'alice@aurora.dev').toLowerCase()],
    mfaEncryptionKey,
    sessionBindUserAgent,
    smtp,
    metricsToken: String(overrides.metricsToken ?? env.METRICS_TOKEN ?? ''),
    storage: String(overrides.storage ?? env.STORAGE_BACKEND ?? 'json').toLowerCase() === 'sqlite' ? 'sqlite' : 'json',
    corsOrigins,
    secretGraceSeconds,
    author,
    repoUrl,
    logLevel,
    brand: 'Aurora ID',
    demo: {
      email: 'alice@aurora.dev',
      password: 'Aurora#2026',
      name: 'Alice Aurora',
      clientId: 'demo-web-app',
      clientName: 'Aurora 示例应用',
      redirectUri: publicRpUrl + '/callback',
      postLogoutRedirectUri: publicRpUrl + '/',
      homepageUrl: publicRpUrl + '/',
    },
    testApp: {
      clientId: 'test-app',
      clientName: 'Aurora 测试应用',
      description: '带本地账号密码登录与 Aurora ID 第三方登录的测试应用',
      redirectUri: publicTestAppUrl + '/callback',
      postLogoutRedirectUri: publicTestAppUrl + '/',
      homepageUrl: publicTestAppUrl + '/',
    },
  };
}
