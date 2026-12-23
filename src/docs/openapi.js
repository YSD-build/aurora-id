import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

function packageVersion() {
  try {
    return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version ?? '0.0.0';
  } catch {
    return '0.0.0';
  }
}

/**
 * OpenAPI 3.0 文档（机器可读）：OIDC/OAuth 端点、验证码公共服务 API 与运维端点。
 * 页面路由（HTML）不在此文档中；人类可读文档见 /docs。
 */
export function buildOpenApiDocument({ issuer = 'http://localhost:4000', brand = 'Aurora ID' } = {}) {
  const errorSchema = {
    type: 'object',
    properties: {
      error: { type: 'string' },
      error_description: { type: 'string' },
    },
  };
  return {
    openapi: '3.0.3',
    info: {
      title: brand + ' API',
      version: packageVersion(),
      description: 'Aurora ID — 基于 OAuth 2.0 / OpenID Connect 的单点登录服务。包含授权、令牌、用户信息、发现文档、动态客户端注册与验证码公共服务。',
      license: { name: 'CC BY-NC-SA 4.0' },
    },
    servers: [{ url: issuer, description: '认证中心' }],
    tags: [
      { name: 'OIDC', description: 'OpenID Connect 发现与用户信息' },
      { name: 'OAuth', description: '授权、令牌与令牌管理' },
      { name: 'Captcha', description: '验证码公共服务（滑块 / 文字点选）' },
      { name: 'System', description: '健康检查、指标与文档' },
    ],
    paths: {
      '/.well-known/openid-configuration': {
        get: {
          tags: ['OIDC'],
          summary: 'OIDC 发现文档',
          responses: { 200: { description: '发现文档（JSON）' } },
        },
      },
      '/.well-known/oauth-authorization-server': {
        get: {
          tags: ['OIDC'],
          summary: 'OAuth 授权服务器元数据（RFC 8414）',
          responses: { 200: { description: '元数据（JSON）' } },
        },
      },
      '/oauth2/auth': {
        get: {
          tags: ['OAuth'],
          summary: '授权端点（授权码 + PKCE）',
          parameters: [
            { name: 'response_type', in: 'query', required: true, schema: { type: 'string', enum: ['code'] } },
            { name: 'client_id', in: 'query', required: true, schema: { type: 'string' } },
            { name: 'redirect_uri', in: 'query', required: true, schema: { type: 'string', format: 'uri' } },
            { name: 'scope', in: 'query', schema: { type: 'string', example: 'openid email profile' } },
            { name: 'state', in: 'query', schema: { type: 'string' } },
            { name: 'nonce', in: 'query', schema: { type: 'string' } },
            { name: 'code_challenge', in: 'query', schema: { type: 'string' } },
            { name: 'code_challenge_method', in: 'query', schema: { type: 'string', enum: ['S256'] } },
            { name: 'acr_values', in: 'query', schema: { type: 'string' }, description: 'urn:aurora-id:acr:password | urn:aurora-id:acr:mfa' },
            { name: 'prompt', in: 'query', schema: { type: 'string', enum: ['none', 'login', 'consent', 'select_account'] } },
          ],
          responses: {
            302: { description: '重定向到登录 / 同意页，或带 code 回调 redirect_uri' },
            400: { description: '参数错误', content: { 'application/json': { schema: errorSchema } } },
          },
        },
      },
      '/oauth2/token': {
        post: {
          tags: ['OAuth'],
          summary: '令牌端点（authorization_code / refresh_token / client_credentials）',
          requestBody: {
            required: true,
            content: {
              'application/x-www-form-urlencoded': {
                schema: {
                  type: 'object',
                  properties: {
                    grant_type: { type: 'string', enum: ['authorization_code', 'refresh_token', 'client_credentials'] },
                    code: { type: 'string' },
                    redirect_uri: { type: 'string' },
                    code_verifier: { type: 'string' },
                    refresh_token: { type: 'string' },
                    client_id: { type: 'string' },
                    client_secret: { type: 'string' },
                    scope: { type: 'string' },
                  },
                },
              },
            },
          },
          responses: {
            200: { description: 'access_token / id_token / refresh_token（JSON）' },
            400: { description: 'invalid_grant / invalid_client 等', content: { 'application/json': { schema: errorSchema } } },
          },
        },
      },
      '/oauth2/userinfo': {
        get: {
          tags: ['OIDC'],
          summary: '用户信息端点',
          security: [{ bearerAuth: [] }],
          responses: { 200: { description: '用户信息（JSON）' }, 401: { description: '令牌无效' } },
        },
      },
      '/oauth2/revoke': {
        post: {
          tags: ['OAuth'],
          summary: '撤销令牌（RFC 7009）',
          requestBody: {
            required: true,
            content: { 'application/x-www-form-urlencoded': { schema: { type: 'object', properties: { token: { type: 'string' }, token_type_hint: { type: 'string' }, client_id: { type: 'string' }, client_secret: { type: 'string' } } } } },
          },
          responses: { 200: { description: '撤销成功（空响应）' } },
        },
      },
      '/oauth2/introspect': {
        post: {
          tags: ['OAuth'],
          summary: '令牌自省（RFC 7662）',
          requestBody: {
            required: true,
            content: { 'application/x-www-form-urlencoded': { schema: { type: 'object', properties: { token: { type: 'string' }, client_id: { type: 'string' }, client_secret: { type: 'string' } } } } },
          },
          responses: { 200: { description: '自省结果（active 等字段）' } },
        },
      },
      '/oauth2/jwks': {
        get: {
          tags: ['OIDC'],
          summary: 'JWKS 公钥集（支持密钥轮换）',
          responses: { 200: { description: 'JWKS（JSON）' } },
        },
      },
      '/oauth2/register': {
        post: {
          tags: ['OAuth'],
          summary: '动态客户端注册（RFC 7591）',
          requestBody: {
            required: true,
            content: { 'application/json': { schema: { type: 'object', properties: { client_name: { type: 'string' }, redirect_uris: { type: 'array', items: { type: 'string', format: 'uri' } }, grant_types: { type: 'array', items: { type: 'string' } }, token_endpoint_auth_method: { type: 'string' } } } } },
          },
          responses: { 201: { description: '客户端凭证与 owner_claim_url' } },
        },
      },
      '/captcha/challenge': {
        get: {
          tags: ['Captcha'],
          summary: '签发验证码挑战（5 种题型：slider / click / icon / rotate / math）',
          description: '开放 API。服务端调用用 keyId + keySecret；浏览器直连模式不传 keySecret，但要求 Origin 命中验证器的 allowedOrigins 白名单（会返回 CORS 头）。完整接入文档见 /captcha-api。',
          parameters: [
            { name: 'keyId', in: 'query', required: true, schema: { type: 'string' } },
            { name: 'keySecret', in: 'query', required: false, schema: { type: 'string' }, description: '服务端模式必填；浏览器直连模式不传' },
            { name: 'clientId', in: 'query', required: false, schema: { type: 'string' }, description: '可选；若填写须与验证器绑定的客户端一致' },
          ],
          responses: {
            200: {
              description: '挑战。通用字段 id、type（slider / click / icon / rotate / math）；滑块另含 mode、holeImage/pieceImage（image）或 puzzleX/puzzleY（legacy）；点选含 chars/icons 与 sequence；旋转含 angle；算术含 question',
            },
            400: { description: 'invalid_key / disabled / client_mismatch / ip_blacklisted', content: { 'application/json': { schema: errorSchema } } },
            429: { description: 'IP 限流（默认 120 次 / 分钟）' },
          },
        },
        options: {
          tags: ['Captcha'],
          summary: 'CORS 预检',
          description: 'Origin 属于任意验证器的 allowedOrigins（或全局 CORS 白名单）时返回 204 与 CORS 头',
          responses: { 204: { description: '预检响应' } },
        },
      },
      '/captcha/verify': {
        post: {
          tags: ['Captcha'],
          summary: '校验验证码答案（5 种题型）',
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  required: ['keyId', 'id', 'answer'],
                  properties: {
                    keyId: { type: 'string' },
                    keySecret: { type: 'string', description: '服务端模式必填；浏览器直连模式不传' },
                    id: { type: 'string' },
                    answer: { description: '滑块：x 坐标（数字）；文字/图标点选：[[x,y],…] 按提示顺序；旋转：顺时针角度（度）；算术：数字结果' },
                    purpose: { type: 'string', enum: ['login'], description: 'login 表示登录提交时一次性消费挑战' },
                  },
                },
              },
            },
          },
          responses: {
            200: { description: '{ ok: true, targetX? } 或 { ok: false }' },
            429: { description: 'IP 限流（默认 120 次 / 分钟）' },
          },
        },
        options: {
          tags: ['Captcha'],
          summary: 'CORS 预检',
          responses: { 204: { description: '预检响应' } },
        },
      },
      '/healthz': {
        get: { tags: ['System'], summary: '健康检查', responses: { 200: { description: 'ok' } } },
      },
      '/metrics': {
        get: {
          tags: ['System'],
          summary: 'Prometheus 文本指标',
          description: '设置 METRICS_TOKEN 时需要 Authorization: Bearer <token> 或 ?token=<token>',
          responses: { 200: { description: 'text/plain; version=0.0.4' }, 401: { description: '未授权' } },
        },
      },
      '/openapi.json': {
        get: { tags: ['System'], summary: '本 OpenAPI 文档', responses: { 200: { description: 'OpenAPI 3.0 JSON' } } },
      },
    },
    components: {
      securitySchemes: {
        bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
      },
    },
  };
}
