/**
 * 轻量 User-Agent 解析：识别浏览器与操作系统，用于会话列表展示与新设备登录提醒。
 */
export function parseUserAgent(value) {
  const text = String(value ?? '');
  if (!text) return { browser: '未知浏览器', os: '未知系统', device: '未知设备', mobile: false };
  const browser = /Edg\//.test(text) ? 'Edge'
    : /OPR\//.test(text) ? 'Opera'
      : /Chrome\//.test(text) ? 'Chrome'
        : /Firefox\//.test(text) ? 'Firefox'
          : /Safari\//.test(text) ? 'Safari'
            : /curl\//.test(text) ? 'curl'
              : /node/i.test(text) ? 'Node.js'
                : '其他浏览器';
  const os = /Windows NT/.test(text) ? 'Windows'
    : /Mac OS X/.test(text) ? 'macOS'
      : /Android/.test(text) ? 'Android'
        : /iPhone|iPad|iPod/.test(text) ? 'iOS'
          : /Linux/.test(text) ? 'Linux'
            : '其他系统';
  const mobile = /Android|iPhone|iPad|iPod|Mobile/.test(text);
  return { browser, os, device: browser + ' · ' + os, mobile };
}

/** 供页面展示的短文本（浏览器 · 系统）。 */
export function describeUserAgent(value) {
  return parseUserAgent(value).device;
}
