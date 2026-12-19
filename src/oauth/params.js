/**
 * 读取单值参数：出现重复参数时报错（OAuth 规范要求重复参数按 invalid_request 处理）。
 * source 可以是 URLSearchParams（查询串）或普通对象（已解析的请求体）。
 */
export function readSingleParams(source, names) {
  const values = {};
  for (const name of names) {
    if (source instanceof URLSearchParams) {
      const all = source.getAll(name);
      if (all.length > 1) return { error: '参数 ' + name + ' 重复出现', values: {} };
      if (all.length === 1) values[name] = all[0];
    } else if (source && typeof source === 'object') {
      const value = source[name];
      if (Array.isArray(value)) return { error: '参数 ' + name + ' 重复出现', values: {} };
      if (value !== undefined && value !== null) values[name] = String(value);
    }
  }
  return { values };
}

/** 把可能是数组的表单字段规整为单值。 */
export function single(value) {
  if (Array.isArray(value)) return value[0];
  return value;
}
