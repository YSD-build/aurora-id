#!/usr/bin/env node
/**
 * 在 Cloudflare 托管的 zone 下创建/更新指向本机公网 IP 的 A 记录。
 *
 * 用法:
 *   node deploy/cf-dns.mjs sso.tokenr.xyz app.tokenr.xyz
 *   node deploy/cf-dns.mjs sso.tokenr.xyz --ip 3.140.208.36
 *   node deploy/cf-dns.mjs sso.tokenr.xyz --proxied   # 默认 DNS only（灰云），由 Caddy 直接签发证书
 *
 * 凭据（按优先级）:
 *   1. 环境变量 CF_API_TOKEN
 *   2. ~/.cf_auth 中的 CF_API_TOKEN=...（chmod 600）
 *
 * 说明:
 *   - 默认 proxied=false：Cloudflare 仅做 DNS 解析，HTTPS 由源站 Caddy + Let's Encrypt 终止（推荐，证书签发不受代理模式影响）。
 *   - 已存在的同名 A 记录会被更新；同名 AAAA/CNAME 记录会被报告为冲突且不删除，需手工确认。
 *   - 记录 TTL 使用 Auto（1）。脚本幂等，可重复执行。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const API_BASE = 'https://api.cloudflare.com/client/v4';

function loadToken() {
  if (process.env.CF_API_TOKEN && process.env.CF_API_TOKEN.trim()) return process.env.CF_API_TOKEN.trim();
  const file = path.join(os.homedir(), '.cf_auth');
  if (fs.existsSync(file)) {
    for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
      const match = /^CF_API_TOKEN=(.+)$/.exec(line.trim());
      if (match && match[1].trim()) return match[1].trim();
    }
  }
  throw new Error('缺少 Cloudflare API Token：请设置环境变量 CF_API_TOKEN，或写入 ~/.cf_auth 的 CF_API_TOKEN=...');
}

async function api(token, pathname, init = {}) {
  const response = await fetch(API_BASE + pathname, {
    ...init,
    headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', ...(init.headers || {}) },
    signal: AbortSignal.timeout(15000),
  });
  let payload;
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!payload.success) {
    throw new Error('Cloudflare API ' + pathname + ' 失败（HTTP ' + response.status + '）: ' + JSON.stringify(payload.errors ?? payload).slice(0, 400));
  }
  return payload.result;
}

/** 从完整主机名逐级向上找到所属的 Cloudflare zone。 */
async function resolveZone(token, host) {
  const labels = host.split('.');
  for (let i = 1; i <= labels.length - 2; i += 1) {
    const candidate = labels.slice(i).join('.');
    const zones = await api(token, '/zones?name=' + encodeURIComponent(candidate) + '&status=active');
    if (zones.length > 0) return zones[0];
  }
  throw new Error('找不到 ' + host + ' 所属的 Cloudflare zone（该域名可能不在 Cloudflare 托管）');
}

async function publicIp() {
  const response = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(8000) });
  const ip = (await response.text()).trim();
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) throw new Error('无法确定公网 IP，请通过 --ip 指定');
  return ip;
}

async function main() {
  const argv = process.argv.slice(2);
  const hosts = [];
  let ip = null;
  let proxied = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--ip') { ip = argv[++i]; continue; }
    if (arg === '--proxied') { proxied = true; continue; }
    if (arg === '--help' || arg === '-h') {
      console.log('用法: node deploy/cf-dns.mjs <hostname>... [--ip <公网IP>] [--proxied]');
      return;
    }
    if (arg.startsWith('--')) throw new Error('未知参数: ' + arg);
    hosts.push(arg);
  }
  if (hosts.length === 0) throw new Error('请至少提供一个主机名，例如: node deploy/cf-dns.mjs sso.tokenr.xyz app.tokenr.xyz');
  for (const host of hosts) {
    if (!/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(host)) {
      throw new Error('主机名不合法: ' + host);
    }
  }
  const token = loadToken();
  const zoneCache = new Map();
  if (!ip) ip = await publicIp();
  console.log('目标 IP: ' + ip + '，代理模式: ' + (proxied ? 'proxied（橙云，需源站 SSL=Full strict）' : 'DNS only（灰云，Caddy 直签证书）'));
  let failures = 0;
  for (const host of hosts) {
    try {
      const labels = host.split('.');
      const zoneKey = labels.slice(1).join('.');
      let zone = zoneCache.get(zoneKey);
      if (!zone) { zone = await resolveZone(token, host); zoneCache.set(zoneKey, zone); }
      const records = await api(token, '/zones/' + zone.id + '/dns_records?name=' + encodeURIComponent(host) + '&per_page=100');
      const existingA = records.find((record) => record.type === 'A');
      const conflicts = records.filter((record) => record.type !== 'A');
      if (conflicts.length > 0) {
        console.log('!! ' + host + ' 存在非 A 记录，未改动，请手工确认: ' + conflicts.map((r) => r.type + ' ' + r.content).join(', '));
        failures += 1;
        continue;
      }
      const body = JSON.stringify({ type: 'A', name: host, content: ip, ttl: 1, proxied, comment: 'Aurora ID (managed by deploy/cf-dns.mjs)' });
      if (existingA) {
        await api(token, '/zones/' + zone.id + '/dns_records/' + existingA.id, { method: 'PUT', body });
        console.log('更新 A 记录: ' + host + ' -> ' + ip + (existingA.content === ip && existingA.proxied === proxied ? '（内容未变）' : ''));
      } else {
        await api(token, '/zones/' + zone.id + '/dns_records', { method: 'POST', body });
        console.log('创建 A 记录: ' + host + ' -> ' + ip + '  (zone ' + zone.name + ')');
      }
    } catch (error) {
      failures += 1;
      console.error('!! ' + host + ': ' + error.message);
    }
  }
  if (failures > 0) process.exitCode = 1;
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
