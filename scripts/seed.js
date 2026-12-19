import { loadConfig } from '../src/config.js';
import { openStore } from '../src/store/db.js';
import { loadOrCreateKeys } from '../src/crypto/keys.js';
import { ensureSeed } from '../src/seed.js';

const config = loadConfig();
const store = openStore(config.dataDir);
const keys = loadOrCreateKeys(config.dataDir);

try {
  const result = await ensureSeed({ config, store, keys });
  await store.close();
  console.log('演示数据已就绪：');
  console.log('  演示用户   ', result.seedInfo.demoUser.email, '/', result.seedInfo.demoUser.password);
  console.log('  客户端 ID  ', result.seedInfo.demoClient.clientId);
  console.log('  客户端密钥 ', result.seedInfo.demoClient.clientSecret);
  console.log('  回调地址   ', result.seedInfo.demoClient.redirectUri);
  console.log('  发现文档   ', config.issuer + '/.well-known/openid-configuration');
  console.log('');
  console.log('测试应用（examples/test-app）：');
  console.log('  客户端 ID  ', result.seedInfo.testAppClient.clientId);
  console.log('  客户端密钥 ', result.seedInfo.testAppClient.clientSecret);
  console.log('  回调地址   ', result.seedInfo.testAppClient.redirectUri);
  console.log('  测试应用   ', config.publicTestAppUrl + '/（本机开发: npm run demo:test-app）');
  console.log('');
  console.log('  数据文件   ', config.dataDir + '/seed.json');
  if (result.userCreated) console.log('  （已创建演示用户）');
  if (result.clientCreated) console.log('  （已创建演示应用）');
  if (result.secretRotated) console.log('  （已生成/重置演示应用密钥）');
  if (result.testAppClientCreated) console.log('  （已创建测试应用客户端）');
  if (result.testAppSecretRotated) console.log('  （已生成/重置测试应用客户端密钥）');
} catch (error) {
  console.error('准备演示数据失败:', error.message);
  process.exitCode = 1;
}
