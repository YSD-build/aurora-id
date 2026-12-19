/**
 * 时间与数值的展示格式化工具（仅用于页面展示，不参与任何校验逻辑）。
 */

/** 把 Unix 秒格式化为 "YYYY-MM-DD HH:mm:ss UTC"。 */
export function formatUtc(seconds) {
  if (typeof seconds !== 'number' || !Number.isFinite(seconds)) return '—';
  const date = new Date(seconds * 1000);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

/** 把 ISO 时间字符串格式化为 UTC 可读时间。 */
export function formatIsoUtc(iso) {
  if (typeof iso !== 'string' || !iso) return '—';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return formatUtc(Math.floor(ms / 1000));
}

/** 把毫秒数格式化为 "123 ms" 或 "1.20 s"。 */
export function formatDuration(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—';
  if (ms < 1000) return Math.max(0, Math.round(ms)) + ' ms';
  return (ms / 1000).toFixed(2) + ' s';
}

/** 把秒数间隔格式化为中文时长，例如 "59 分 30 秒"。 */
export function formatSpan(totalSeconds) {
  let seconds = Math.max(0, Math.round(Number(totalSeconds) || 0));
  const hours = Math.floor(seconds / 3600);
  seconds -= hours * 3600;
  const minutes = Math.floor(seconds / 60);
  seconds -= minutes * 60;
  const parts = [];
  if (hours > 0) parts.push(hours + ' 小时');
  if (minutes > 0) parts.push(minutes + ' 分');
  if (seconds > 0 || parts.length === 0) parts.push(seconds + ' 秒');
  return parts.join(' ');
}

/**
 * 可读时间描述，例如 "2026-12-19 19:10:00 UTC（59 分 59 秒后）"。
 * @param {number} unixSeconds
 * @param {number} nowSeconds
 */
export function describeTime(unixSeconds, nowSeconds) {
  const base = formatUtc(unixSeconds);
  if (base === '—') return base;
  const diff = unixSeconds - nowSeconds;
  if (diff > 0) return base + '（' + formatSpan(diff) + '后）';
  if (diff < 0) return base + '（' + formatSpan(-diff) + '前）';
  return base + '（当前时刻）';
}

/** 美化 JSON 文本；序列化失败时回退为 String。 */
export function prettyJson(value) {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}
