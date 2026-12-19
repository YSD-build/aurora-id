/**
 * RP 演示应用的配置加载。
 * 读取环境变量，缺省值回退到 data/seed.json（由 npm run seed 生成）。
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

/** examples/rp-demo 目录 */
export const RP_DIR = path.resolve(__dirname, '..');
/** 项目根目录 */
export const PROJECT_ROOT = path.resolve(RP_DIR, '..', '..');

export const DEFAULT_ISSUER = 'http://localhost:4000';
export const DEFAULT_CLIENT_ID = 'demo-web-app';
/** 授权请求使用的 scope：openid 必需；offline_access 用于申请 refresh_token。 */
export const DEFAULT_SCOPE = 'openid email profile offline_access';

function trimTrailingSlash(value) {
  return String(value ?? '').trim().replace(/\/+$/, '');
}

function parsePort(value, fallback) {
  const port = Number(value);
  return Number.isInteger(port) && port > 0 && port < 65536 ? port : fallback;
}

function readSeed(file) {
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw new Error('读取种子文件失败（' + file + '）：' + error.message);
  }
  try {
    const data = JSON.parse(text);
    return data && typeof data === 'object' ? data : null;
  } catch (error) {
    throw new Error('解析种子文件失败（' + file + '）：' + error.message);
  }
}

/**
 * 加载配置。优先级：环境变量 > data/seed.json > 内置默认值。
 * 支持的环境变量：RP_PORT、RP_HOST、RP_BASE_URL、AURORA_ISSUER、RP_CLIENT_ID、RP_CLIENT_SECRET、RP_SEED_FILE。
 */
export function loadConfig(env = process.env) {
  const seedFile = env.RP_SEED_FILE ? path.resolve(env.RP_SEED_FILE) : path.join(PROJECT_ROOT, 'data', 'seed.json');
  const seed = readSeed(seedFile);
  const demoClient = seed && seed.demoClient && typeof seed.demoClient === 'object' ? seed.demoClient : {};

  const port = parsePort(env.RP_PORT, 4100);
  const host = String(env.RP_HOST || '127.0.0.1').trim();
  const baseUrl = trimTrailingSlash(env.RP_BASE_URL || 'http://localhost:' + port);

  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') throw new Error('协议');
  } catch {
    throw new Error('RP_BASE_URL 不是合法的 http(s) 地址：' + baseUrl);
  }

  const issuer = trimTrailingSlash(env.AURORA_ISSUER || seed?.issuer || DEFAULT_ISSUER);
  if (!/^https?:\/\//.test(issuer)) {
    throw new Error('issuer 必须是 http(s) 地址：' + issuer);
  }

  const clientId = String(env.RP_CLIENT_ID || demoClient.clientId || DEFAULT_CLIENT_ID).trim();
  // 机密客户端密钥：优先环境变量，其次 seed.json；两者都没有时由 server.js 给出明确提示并退出。
  const clientSecret = String(env.RP_CLIENT_SECRET || demoClient.clientSecret || '');

  return {
    port,
    host,
    baseUrl,
    issuer,
    clientId,
    clientSecret,
    /** 回调地址必须与注册的 redirect_uri 完全一致 */
    redirectUri: baseUrl + '/callback',
    /** 单点登出后跳回 RP 根地址 */
    postLogoutRedirectUri: baseUrl + '/',
    scope: DEFAULT_SCOPE,
    seedFile,
    seedFound: Boolean(seed),
  };
}
