-- Aurora ID — PHP + MySQL schema (v1.15 compatible)
-- 所有时间列使用 ISO-8601 UTC 字符串（VARCHAR(32)），与 Node 版数据格式保持一致。
SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

CREATE TABLE IF NOT EXISTS users (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  email VARCHAR(254) NOT NULL,
  emailVerified TINYINT(1) NOT NULL DEFAULT 1,
  name VARCHAR(120) NOT NULL,
  picture VARCHAR(1024) NULL,
  passwordHash VARCHAR(255) NOT NULL,
  disabled TINYINT(1) NOT NULL DEFAULT 0,
  role VARCHAR(16) NOT NULL DEFAULT 'user',
  mfa JSON NULL,
  UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS clients (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  clientId VARCHAR(128) NOT NULL,
  clientSecretHash VARCHAR(128) NULL,
  secretIssuedAt VARCHAR(32) NULL,
  name VARCHAR(120) NOT NULL,
  description VARCHAR(1024) NULL,
  homepageUrl VARCHAR(1024) NULL,
  redirectUris JSON NULL,
  postLogoutRedirectUris JSON NULL,
  backchannelLogoutUri VARCHAR(1024) NULL,
  frontchannelLogoutUri VARCHAR(1024) NULL,
  scopes JSON NULL,
  isPublic TINYINT(1) NOT NULL DEFAULT 0,
  ownerUserId VARCHAR(64) NULL,
  source VARCHAR(16) NOT NULL DEFAULT 'console',
  registeredIp VARCHAR(64) NULL,
  disabled TINYINT(1) NOT NULL DEFAULT 0,
  claimedAt VARCHAR(32) NULL,
  UNIQUE KEY uq_clients_clientId (clientId),
  KEY idx_clients_owner (ownerUserId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS sessions (
  id VARCHAR(128) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  userId VARCHAR(64) NOT NULL,
  expiresAt VARCHAR(32) NOT NULL,
  authTime VARCHAR(32) NULL,
  amr JSON NULL,
  userAgent VARCHAR(400) NULL,
  uaHash VARCHAR(64) NULL,
  ip VARCHAR(64) NULL,
  flash JSON NULL,
  KEY idx_sessions_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS auth_codes (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  codeHash VARCHAR(128) NOT NULL,
  clientId VARCHAR(128) NOT NULL,
  userId VARCHAR(64) NOT NULL,
  redirectUri VARCHAR(2048) NOT NULL,
  scopes JSON NULL,
  codeChallenge VARCHAR(255) NULL,
  codeChallengeMethod VARCHAR(16) NULL,
  nonce VARCHAR(255) NULL,
  authTime VARCHAR(32) NULL,
  amr JSON NULL,
  acr VARCHAR(64) NULL,
  expiresAt VARCHAR(32) NOT NULL,
  usedAt VARCHAR(32) NULL,
  UNIQUE KEY uq_auth_codes_hash (codeHash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS auth_requests (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  clientId VARCHAR(128) NOT NULL,
  redirectUri VARCHAR(2048) NOT NULL,
  scopes JSON NULL,
  state VARCHAR(512) NULL,
  nonce VARCHAR(255) NULL,
  codeChallenge VARCHAR(255) NULL,
  codeChallengeMethod VARCHAR(16) NULL,
  prompt JSON NULL,
  loginHint VARCHAR(255) NULL,
  originalQuery TEXT NULL,
  userId VARCHAR(64) NOT NULL,
  expiresAt VARCHAR(32) NOT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  tokenHash VARCHAR(128) NOT NULL,
  grantId VARCHAR(64) NOT NULL,
  clientId VARCHAR(128) NOT NULL,
  userId VARCHAR(64) NOT NULL,
  scopes JSON NULL,
  authTime VARCHAR(32) NULL,
  amr JSON NULL,
  acr VARCHAR(64) NULL,
  expiresAt VARCHAR(32) NOT NULL,
  accessJtis JSON NULL,
  rotatedFrom VARCHAR(64) NULL,
  rotatedAt VARCHAR(32) NULL,
  revokedAt VARCHAR(32) NULL,
  revokedReason VARCHAR(64) NULL,
  UNIQUE KEY uq_refresh_hash (tokenHash),
  KEY idx_refresh_grant (grantId),
  KEY idx_refresh_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS consents (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  userId VARCHAR(64) NOT NULL,
  clientId VARCHAR(128) NOT NULL,
  scopes JSON NULL,
  grantedAt VARCHAR(32) NULL,
  KEY idx_consents_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS audit_logs (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  type VARCHAR(80) NOT NULL,
  userId VARCHAR(64) NULL,
  clientId VARCHAR(128) NULL,
  ip VARCHAR(64) NULL,
  uaHash VARCHAR(64) NULL,
  detail VARCHAR(1024) NULL,
  at VARCHAR(32) NULL,
  KEY idx_audit_user (userId),
  KEY idx_audit_type (type),
  KEY idx_audit_created (createdAt)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS revoked_jtis (
  id VARCHAR(128) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  jti VARCHAR(128) NOT NULL,
  exp BIGINT NULL,
  KEY idx_revoked_jti (jti)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS email_tokens (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  tokenHash VARCHAR(128) NOT NULL,
  userId VARCHAR(64) NULL,
  email VARCHAR(254) NULL,
  scopes JSON NULL,
  expiresAt VARCHAR(32) NOT NULL,
  usedAt VARCHAR(32) NULL,
  UNIQUE KEY uq_email_token_hash (tokenHash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS reset_tokens (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  tokenHash VARCHAR(128) NOT NULL,
  userId VARCHAR(64) NULL,
  email VARCHAR(254) NULL,
  scopes JSON NULL,
  expiresAt VARCHAR(32) NOT NULL,
  usedAt VARCHAR(32) NULL,
  UNIQUE KEY uq_reset_token_hash (tokenHash)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS captcha_challenges (
  id VARCHAR(128) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  verifierId VARCHAR(64) NULL,
  type VARCHAR(16) NOT NULL DEFAULT 'slider',
  imageUrl VARCHAR(1024) NULL,
  mode VARCHAR(16) NULL,
  x INT NULL,
  y INT NULL,
  tolerance INT NULL,
  angle INT NULL,
  question VARCHAR(64) NULL,
  answer VARCHAR(64) NULL,
  chars JSON NULL,
  icons JSON NULL,
  sequence JSON NULL,
  charWidth INT NULL,
  charHeight INT NULL,
  expiresAt VARCHAR(32) NOT NULL,
  usedAt VARCHAR(32) NULL,
  preVerifiedAt VARCHAR(32) NULL,
  preVerifiedAnswer JSON NULL,
  KEY idx_challenge_verifier (verifierId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS captcha_verifiers (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  keyId VARCHAR(128) NOT NULL,
  keySecretHash VARCHAR(128) NULL,
  ownerUserId VARCHAR(64) NULL,
  clientId VARCHAR(128) NULL,
  name VARCHAR(128) NOT NULL,
  imageUrl VARCHAR(1024) NULL,
  system TINYINT(1) NOT NULL DEFAULT 0,
  settings JSON NULL,
  UNIQUE KEY uq_verifier_keyId (keyId),
  KEY idx_verifier_owner (ownerUserId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS captcha_usages (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  verifierId VARCHAR(64) NULL,
  clientId VARCHAR(128) NULL,
  keyId VARCHAR(128) NULL,
  ip VARCHAR(64) NULL,
  type VARCHAR(16) NOT NULL,
  challengeId VARCHAR(128) NULL,
  at VARCHAR(32) NULL,
  KEY idx_usage_verifier (verifierId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mfa_setups (
  id VARCHAR(128) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  userId VARCHAR(64) NOT NULL,
  secret TEXT NOT NULL,
  expiresAt VARCHAR(32) NOT NULL,
  KEY idx_mfa_setup_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS mfa_logins (
  id VARCHAR(128) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  userId VARCHAR(64) NOT NULL,
  `continue` VARCHAR(2048) NULL,
  attempts INT NOT NULL DEFAULT 0,
  ip VARCHAR(64) NULL,
  userAgent VARCHAR(400) NULL,
  expiresAt VARCHAR(32) NOT NULL,
  KEY idx_mfa_login_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS rate_limits (
  id VARCHAR(191) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  `key` VARCHAR(191) NULL,
  start BIGINT NULL,
  count INT NOT NULL DEFAULT 0,
  KEY idx_rate_key (`key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS settings (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  requireMfa TINYINT(1) NOT NULL DEFAULT 0,
  loginCaptchaMode VARCHAR(32) NULL,
  systemVerifierType VARCHAR(16) NULL,
  systemVerifierDifficulty INT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  userId VARCHAR(64) NULL,
  data JSON NULL,
  KEY idx_webauthn_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS webauthn_challenges (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  createdAt VARCHAR(32) NOT NULL,
  updatedAt VARCHAR(32) NULL,
  userId VARCHAR(64) NULL,
  data JSON NULL,
  KEY idx_webauthn_challenge_user (userId)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

SET FOREIGN_KEY_CHECKS = 1;
