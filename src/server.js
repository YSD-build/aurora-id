import { loadConfig } from './config.js';
import { createAuroraApp } from './app.js';
import { ensureSeed } from './seed.js';

const config = loadConfig();
const aurora = createAuroraApp({ config });

await ensureSeed(aurora);

const server = await aurora.listen();
const address = server.address();
const port = typeof address === 'object' && address ? address.port : config.port;
if (port !== config.port) config.issuer = 'http://localhost:' + port;

const lines = [
  '',
  '  Aurora ID —— OAuth 2.0 / OpenID Connect 单点登录系统',
  '  ------------------------------------------------------------',
  '  认证中心        ' + config.issuer,
  '  发现文档        ' + config.issuer + '/.well-known/openid-configuration',
  '  开发者控制台    ' + config.issuer + '/apps',
  '  示例应用        ' + config.publicRpUrl + '/',
  '  测试应用        ' + config.publicTestAppUrl + '/',
  '                  （本机开发运行: npm run demo:rp / npm run demo:test-app）',
  '',
  '  演示账号        ' + config.demo.email + ' / ' + config.demo.password,
  '  演示客户端      ' + config.demo.clientId + '（密钥见 data/seed.json）',
  '',
  '  数据目录        ' + config.dataDir,
  '  按 Ctrl+C 退出',
  '',
];
process.stdout.write(lines.join('\n') + '\n');

let closing = false;
async function shutdown(signal) {
  if (closing) return;
  closing = true;
  process.stdout.write('\n[aurora-id] 收到 ' + signal + '，正在关闭…\n');
  try {
    await aurora.close();
  } catch (error) {
    console.error('[aurora-id] 关闭出错:', error);
  }
  process.exit(0);
}
process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));
