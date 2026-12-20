import { formatDateTime } from '../util/format.js';

/** 用量事件类型与展示文案。 */
export const USAGE_TYPE_LABELS = {
  issue: '签发挑战',
  pass: '验证通过',
  fail: '验证失败',
  bypass: '白名单免验证',
};

const DAY_FORMATTER = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
});

function dayKey(date) {
  return DAY_FORMATTER.format(date);
}

/**
 * 记录一次验证码用量事件（签发 / 通过 / 失败 / 白名单免验证）。
 * 注意：仅用于统计与展示，失败不影响主流程。
 */
export function recordCaptchaUsage(store, entry = {}) {
  if (!store || !entry.verifierId || !USAGE_TYPE_LABELS[entry.type]) return null;
  return store.insert('captchaUsages', {
    verifierId: entry.verifierId,
    clientId: entry.clientId ?? null,
    keyId: entry.keyId ?? null,
    ip: entry.ip ?? null,
    type: entry.type,
    challengeId: entry.challengeId ?? null,
    at: new Date().toISOString(),
  });
}

/** 某验证器的最近用量明细（倒序）。 */
export function recentUsages(store, verifierId, limit = 50) {
  return store
    .find('captchaUsages', (item) => item.verifierId === verifierId)
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
    .slice(0, limit);
}

/** 汇总某验证器的用量：总量、今日、成功率、最近 7 天趋势、最近使用时间。 */
export function usageSummary(store, verifierId, now = new Date()) {
  const records = store.find('captchaUsages', (item) => item.verifierId === verifierId);
  const todayKey = dayKey(now);
  const days = [];
  for (let i = 6; i >= 0; i -= 1) {
    const date = new Date(now.getTime() - i * 24 * 3600 * 1000);
    const key = dayKey(date);
    days.push({ key, label: key.slice(5).replace('-', '/'), issues: 0, pass: 0, fail: 0, bypass: 0 });
  }
  const buckets = new Map(days.map((day) => [day.key, day]));

  let totalIssues = 0;
  let totalPass = 0;
  let totalFail = 0;
  let totalBypass = 0;
  let todayIssues = 0;
  let todayPass = 0;
  let lastUsedAt = null;

  for (const record of records) {
    const at = Date.parse(record.at);
    if (Number.isNaN(at)) continue;
    if (!lastUsedAt || at > lastUsedAt) lastUsedAt = at;
    const key = dayKey(new Date(at));
    const bucket = buckets.get(key);
    if (record.type === 'issue') {
      totalIssues += 1;
      if (bucket) bucket.issues += 1;
      if (key === todayKey) todayIssues += 1;
    } else if (record.type === 'pass') {
      totalPass += 1;
      if (bucket) bucket.pass += 1;
      if (key === todayKey) todayPass += 1;
    } else if (record.type === 'fail') {
      totalFail += 1;
      if (bucket) bucket.fail += 1;
    } else if (record.type === 'bypass') {
      totalBypass += 1;
      if (bucket) bucket.bypass += 1;
    }
  }

  const attempts = totalPass + totalFail;
  const successRate = attempts > 0 ? Math.round((totalPass / attempts) * 100) : null;
  return {
    totalIssues,
    totalPass,
    totalFail,
    totalBypass,
    attempts,
    successRate,
    successRateText: successRate === null ? '—' : successRate + '%',
    todayIssues,
    todayPass,
    lastUsedAt,
    lastUsedText: lastUsedAt ? formatDateTime(lastUsedAt) : '暂无',
    days,
  };
}

/** 合并多个验证器的汇总（用于列表页顶部总览）。 */
export function mergeSummaries(summaries) {
  const totals = { totalIssues: 0, totalPass: 0, totalFail: 0, totalBypass: 0, todayIssues: 0, todayPass: 0, lastUsedAt: null };
  for (const item of summaries) {
    totals.totalIssues += item.totalIssues;
    totals.totalPass += item.totalPass;
    totals.totalFail += item.totalFail;
    totals.totalBypass += item.totalBypass;
    totals.todayIssues += item.todayIssues;
    totals.todayPass += item.todayPass;
    if (item.lastUsedAt && (!totals.lastUsedAt || Date.parse(item.lastUsedAt) > Date.parse(totals.lastUsedAt))) totals.lastUsedAt = item.lastUsedAt;
  }
  const attempts = totals.totalPass + totals.totalFail;
  const successRate = attempts > 0 ? Math.round((totals.totalPass / attempts) * 100) : null;
  return {
    ...totals,
    attempts,
    successRate,
    successRateText: successRate === null ? '—' : successRate + '%',
    lastUsedText: totals.lastUsedAt ? formatDateTime(totals.lastUsedAt) : '暂无',
  };
}

/** 生成最近 7 天趋势图的坐标数据（SVG 柱状图，签发 vs 通过）。 */
export function buildChartModel(summary, options = {}) {
  const width = options.width ?? 560;
  const height = options.height ?? 160;
  const baseY = options.baseY ?? 128;
  const top = 22;
  const maxBarHeight = baseY - top;
  const values = summary.days.flatMap((day) => [day.issues, day.pass]);
  const maxValue = Math.max(1, ...values);
  const groupWidth = width / summary.days.length;
  const barWidth = 18;
  const gap = 6;
  const items = summary.days.map((day, index) => {
    const groupCenter = groupWidth * index + groupWidth / 2;
    const issueH = Math.round((day.issues / maxValue) * maxBarHeight);
    const passH = Math.round((day.pass / maxValue) * maxBarHeight);
    const totalWidth = barWidth * 2 + gap;
    const issueX = Math.round(groupCenter - totalWidth / 2);
    const passX = issueX + barWidth + gap;
    return {
      ...day,
      issueX,
      passX,
      issueY: baseY - issueH,
      passY: baseY - passH,
      issueH,
      passH,
      issueLabelX: issueX + barWidth / 2,
      passLabelX: passX + barWidth / 2,
      issueLabelY: Math.max(12, baseY - issueH - 5),
      passLabelY: Math.max(12, baseY - passH - 5),
      labelX: Math.round(groupCenter),
      labelY: baseY + 20,
      baselineY: baseY,
    };
  });
  return { width, height, baseY, barWidth, days: items };
}
