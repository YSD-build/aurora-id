/**
 * 结构化 JSON 行日志。
 */
const LEVELS = { debug: 10, info: 20, warn: 30, error: 40, silent: 100 };

export function createLogger(bindings = {}, options = {}) {
  const levelName = options.level ?? bindings.level ?? 'info';
  const threshold = LEVELS[levelName] ?? LEVELS.info;
  const stream = options.stream ?? process.stdout;

  function write(level, message, meta) {
    if ((LEVELS[level] ?? LEVELS.info) < threshold) return;
    const entry = { time: new Date().toISOString(), level, msg: message, ...bindings, ...(meta ?? {}) };
    delete entry.level_;
    try {
      stream.write(JSON.stringify(entry) + '\n');
    } catch {
      /* 忽略日志写入失败 */
    }
  }

  const logger = {
    level: levelName,
    debug: (message, meta) => write('debug', message, meta),
    info: (message, meta) => write('info', message, meta),
    warn: (message, meta) => write('warn', message, meta),
    error: (message, meta) => write('error', message, meta),
    child: (extra) => createLogger({ ...bindings, ...extra }, { level: levelName, stream }),
  };
  return logger;
}
