import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (name) => fs.readFileSync(path.join(ROOT, name), 'utf8');

describe('容器化部署（Docker / Compose）', () => {
  test('Dockerfile：Node 基础镜像、生产入口与端口', () => {
    const dockerfile = read('Dockerfile');
    assert.match(dockerfile, /FROM node:22-alpine/);
    assert.match(dockerfile, /WORKDIR \/app/);
    assert.match(dockerfile, /CMD \["node", "src\/server\.js"\]/);
    assert.match(dockerfile, /EXPOSE 4000/);
    assert.match(dockerfile, /VOLUME \["\/app\/data"\]/);
    assert.ok(!dockerfile.includes('npm install'), '零依赖项目不应执行 npm install');
  });

  test('docker-compose：认证中心 / 示例 RP / 测试应用与共享数据卷', () => {
    const compose = read('docker-compose.yml');
    for (const service of ['aurora-auth', 'aurora-rp', 'aurora-test-app']) {
      assert.ok(compose.includes(service + ':'), '缺少服务 ' + service);
    }
    assert.match(compose, /volumes:\s*\n\s*- aurora-data:\/app\/data/);
    assert.ok(compose.includes('ISSUER:'));
    assert.ok(compose.includes('TRUST_PROXY: "1"'));
    assert.ok(compose.includes('SMTP_HOST:'));
    assert.ok(compose.includes('METRICS_TOKEN:'));
    assert.ok(compose.includes('depends_on:'));
    assert.ok(compose.includes('ports:'));
    // 端口映射齐全
    for (const port of ['4000:4000', '4100:4100', '4200:4200']) assert.ok(compose.includes(port), '缺少端口映射 ' + port);
  });

  test('.dockerignore 排除本地数据与依赖目录', () => {
    const ignore = read('.dockerignore');
    for (const entry of ['node_modules', 'data', '.git']) assert.ok(ignore.split('\n').includes(entry), '应忽略 ' + entry);
  });
});
