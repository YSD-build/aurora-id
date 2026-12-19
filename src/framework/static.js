import fs from 'node:fs';
import path from 'node:path';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json',
};

/**
 * 生成静态资源处理器。返回值表明是否已处理该请求（true = 已响应，false = 交给后续路由）。
 */
export function createStaticHandler(mount, directory, options = {}) {
  const rootDir = path.resolve(directory);
  const mountPath = mount === '/' ? '' : mount.replace(/\/+$/, '');
  const cacheControl = options.cacheControl ?? 'public, max-age=0, must-revalidate';

  return async function staticHandler(ctx) {
    if (ctx.method !== 'GET' && ctx.method !== 'HEAD') return false;
    const pathname = ctx.path;
    if (mountPath) {
      if (pathname !== mountPath && !pathname.startsWith(mountPath + '/')) return false;
    }
    let relative = mountPath ? pathname.slice(mountPath.length) : pathname;
    if (!relative || relative === '/') return false;
    try {
      relative = decodeURIComponent(relative);
    } catch {
      ctx.text('400 Bad Request', 400);
      return true;
    }
    if (relative.includes('\0') || relative.includes('..')) {
      ctx.text('403 Forbidden', 403);
      return true;
    }
    const filePath = path.resolve(rootDir, '.' + relative);
    if (filePath !== rootDir && !filePath.startsWith(rootDir + path.sep)) {
      ctx.text('403 Forbidden', 403);
      return true;
    }
    let stat;
    try {
      stat = fs.statSync(filePath);
    } catch {
      return false;
    }
    if (!stat.isFile()) return false;

    const etag = '"' + stat.size.toString(16) + '-' + Math.floor(stat.mtimeMs).toString(16) + '"';
    const lastModified = new Date(stat.mtimeMs).toUTCString();
    ctx.set('Content-Type', MIME_TYPES[path.extname(filePath).toLowerCase()] ?? 'application/octet-stream');
    ctx.set('ETag', etag);
    ctx.set('Last-Modified', lastModified);
    ctx.set('Cache-Control', cacheControl);

    const ifNoneMatch = ctx.header('if-none-match');
    if (ifNoneMatch && ifNoneMatch.split(',').map((v) => v.trim()).includes(etag)) {
      ctx.res.statusCode = 304;
      ctx.flushCookies();
      ctx.res.end();
      ctx.finished = true;
      ctx.statusCode = 304;
      return true;
    }

    ctx.res.statusCode = 200;
    ctx.set('Content-Length', String(stat.size));
    ctx.flushCookies();
    if (ctx.method === 'HEAD') {
      ctx.res.end();
    } else {
      await new Promise((resolve) => {
        const stream = fs.createReadStream(filePath);
        stream.on('error', () => {
          if (!ctx.res.writableEnded) ctx.res.end();
          resolve();
        });
        stream.on('end', resolve);
        stream.pipe(ctx.res);
      });
    }
    ctx.finished = true;
    ctx.statusCode = 200;
    return true;
  };
}
