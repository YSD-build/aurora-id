import fs from 'node:fs';
import path from 'node:path';

/**
 * 自研模板引擎：零依赖，支持
 *   {{ expr }} / {{{ expr }}}、{{#if}}/{{else if}}/{{else}}/{{/if}}、
 *   {{#unless}}、{{#each}}（@index/@key/@first/@last/this/../）、{{#with}}、
 *   {{> partial}} 与 {{! 注释 }}。
 * 表达式仅支持路径访问（a.b.c）与字面量，不做任意代码求值。
 */

export class TemplateError extends Error {
  constructor(message, file) {
    super(file ? message + ' [' + file + ']' : message);
    this.name = 'TemplateError';
    this.file = file ?? null;
  }
}

const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };

export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (ch) => ESCAPES[ch]);
}

function stringify(value) {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (value instanceof Date) return value.toISOString();
  if (Array.isArray(value)) return value.map(stringify).join(', ');
  return String(value);
}

/** 取出数组项帧中的原始值（如果是原始值帧）。 */
function primitiveOf(frame) {
  if (frame && typeof frame === 'object' && frame.__primitive === true) return frame.this;
  return frame;
}

function getPath(value, pathText) {
  if (pathText === undefined || pathText === null || pathText === '') return value;
  let current = value;
  for (const key of String(pathText).split('.')) {
    if (current === null || current === undefined) return undefined;
    if (key === 'length' && (typeof current === 'string' || Array.isArray(current))) {
      current = current.length;
      continue;
    }
    if (key === 'this') {
      current = primitiveOf(current);
      continue;
    }
    current = current[key];
  }
  return current;
}

function lookup(expr, scopes) {
  let text = String(expr ?? '').trim();
  if (!text) return undefined;
  if (text === 'true') return true;
  if (text === 'false') return false;
  if (text === 'null') return null;
  if (text === 'undefined') return undefined;
  if (/^-?\d+(?:\.\d+)?$/.test(text)) return Number(text);
  const literal = /^(['"])([\s\S]*)\1$/.exec(text);
  if (literal) return literal[2];

  let depth = 0;
  while (text.startsWith('../')) {
    depth += 1;
    text = text.slice(3);
  }
  if (depth >= scopes.length) return undefined;
  const frames = scopes.slice(depth);
  const top = frames[0];
  if (text === 'this') return primitiveOf(top);
  if (text.startsWith('this.')) return getPath(primitiveOf(top), text.slice(5));
  if (text.startsWith('@')) return getPath(top, text);

  const [head, ...rest] = text.split('.');
  for (const frame of frames) {
    if (frame !== null && typeof frame === 'object' && Object.prototype.hasOwnProperty.call(frame, head)) {
      return getPath(frame[head], rest.join('.'));
    }
  }
  return undefined;
}

function tokenize(source, file) {
  const tokens = [];
  let index = 0;
  const length = source.length;
  while (index < length) {
    const open = source.indexOf('{{', index);
    if (open === -1) {
      tokens.push({ type: 'text', value: source.slice(index) });
      break;
    }
    if (open > index) tokens.push({ type: 'text', value: source.slice(index, open) });
    if (source.startsWith('{{{', open)) {
      const close = source.indexOf('}}}', open + 3);
      if (close === -1) throw new TemplateError('未闭合的 {{{ 标签', file);
      tokens.push({ type: 'raw', value: source.slice(open + 3, close).trim() });
      index = close + 3;
      continue;
    }
    const close = source.indexOf('}}', open + 2);
    if (close === -1) throw new TemplateError('未闭合的 {{ 标签', file);
    tokens.push({ type: 'tag', value: source.slice(open + 2, close).trim() });
    index = close + 2;
  }
  return tokens;
}

function parseTemplate(tokens, file) {
  const root = { type: 'root', nodes: [] };
  /** @type {{ kind: string, openTag?: string, node?: any, branchIndex?: number, inElse?: boolean, nodes?: any[] }[]} */
  const stack = [{ kind: 'root', nodes: root.nodes }];
  const fail = (message) => {
    throw new TemplateError(message, file);
  };
  const top = () => stack[stack.length - 1];
  const currentNodes = () => {
    const frame = top();
    if (frame.kind === 'if') {
      return frame.inElse ? frame.node.elseNodes : frame.node.branches[frame.branchIndex].nodes;
    }
    if (frame.kind === 'each' || frame.kind === 'with') {
      return frame.inElse ? frame.node.elseNodes : frame.node.nodes;
    }
    return frame.nodes;
  };

  for (const token of tokens) {
    if (token.type === 'text') {
      currentNodes().push({ type: 'text', value: token.value });
      continue;
    }
    if (token.type === 'raw') {
      currentNodes().push({ type: 'raw', expr: token.value });
      continue;
    }
    const content = token.value;
    if (!content || content.startsWith('!')) continue;
    if (content.startsWith('>')) {
      const name = content.slice(1).trim();
      if (!name) fail('partial 名称不能为空');
      currentNodes().push({ type: 'partial', name });
      continue;
    }
    if (content.startsWith('#')) {
      const match = /^#(if|unless|each|with)\b\s*([\s\S]*)$/.exec(content);
      if (!match) fail('无法识别的块标签: {{' + content + '}}');
      const kind = match[1];
      const expr = (match[2] ?? '').trim();
      if (!expr) fail('{{#' + kind + '}} 缺少表达式');
      if (kind === 'if' || kind === 'unless') {
        const node = { type: 'if', branches: [{ cond: expr, negate: kind === 'unless', nodes: [] }], elseNodes: [] };
        currentNodes().push(node);
        stack.push({ kind: 'if', openTag: kind, node, branchIndex: 0, inElse: false });
      } else {
        const node = { type: kind, expr, nodes: [], elseNodes: [] };
        currentNodes().push(node);
        stack.push({ kind, openTag: kind, node, inElse: false });
      }
      continue;
    }
    if (content.startsWith('/')) {
      const match = /^\/(if|unless|each|with)$/.exec(content);
      if (!match) fail('无法识别的闭合标签: {{' + content + '}}');
      const tag = match[1];
      const frame = top();
      if (frame.kind === 'root') fail('多余的闭合标签: {{/' + tag + '}}');
      const expected = frame.openTag === 'unless' ? 'unless' : frame.openTag;
      if (expected !== tag) fail('闭合标签不匹配: 需要 {{/' + expected + '}}，实际是 {{/' + tag + '}}');
      stack.pop();
      continue;
    }
    if (content === 'else' || content.startsWith('else ')) {
      const frame = top();
      if (frame.kind === 'root') fail('{{else}} 不在块内');
      if (frame.inElse) fail('同一块内出现多个 {{else}}');
      if (content === 'else') {
        frame.inElse = true;
        continue;
      }
      // else if ...
      if (frame.kind !== 'if') fail('只有 if 块支持 else if');
      if (!content.startsWith('else if ')) fail('无法识别的 else 标签: {{' + content + '}}');
      const cond = content.slice(8).trim();
      if (!cond) fail('{{else if}} 缺少条件');
      frame.node.branches.push({ cond, negate: false, nodes: [] });
      frame.branchIndex = frame.node.branches.length - 1;
      continue;
    }
    currentNodes().push({ type: 'output', expr: content });
  }

  if (stack.length > 1) {
    const frame = top();
    fail('块未闭合: {{#' + (frame.openTag ?? frame.kind) + '}}');
  }
  return root;
}

function makeItemFrame(item, index, key, total) {
  const meta = { '@index': index, '@key': key, '@first': index === 0, '@last': index === total - 1 };
  if (item !== null && typeof item === 'object') {
    const frame = Object.create(null);
    Object.assign(frame, meta, item);
    frame.__itemFrame = true;
    return frame;
  }
  const frame = Object.create(null);
  Object.assign(frame, meta, { __itemFrame: true, __primitive: true, this: item });
  return frame;
}

function renderNodes(nodes, scopes, env) {
  let out = '';
  for (const node of nodes) {
    switch (node.type) {
      case 'text':
        out += node.value;
        break;
      case 'raw':
        out += stringify(lookup(node.expr, scopes));
        break;
      case 'output':
        out += escapeHtml(stringify(lookup(node.expr, scopes)));
        break;
      case 'if': {
        let matched = false;
        for (const branch of node.branches) {
          let value = lookup(branch.cond, scopes);
          if (branch.negate) value = !value;
          if (value) {
            out += renderNodes(branch.nodes, scopes, env);
            matched = true;
            break;
          }
        }
        if (!matched) out += renderNodes(node.elseNodes, scopes, env);
        break;
      }
      case 'each': {
        const list = lookup(node.expr, scopes);
        /** @type {[string|number, any][]} */
        let entries = [];
        if (Array.isArray(list)) {
          entries = list.map((item, i) => [i, item]);
        } else if (list !== null && typeof list === 'object') {
          entries = Object.entries(list);
        }
        if (entries.length === 0) {
          out += renderNodes(node.elseNodes, scopes, env);
          break;
        }
        for (let i = 0; i < entries.length; i += 1) {
          const [key, item] = entries[i];
          const frame = makeItemFrame(item, i, key, entries.length);
          out += renderNodes(node.nodes, [frame, ...scopes], env);
        }
        break;
      }
      case 'with': {
        const value = lookup(node.expr, scopes);
        if (value !== null && value !== undefined) {
          out += renderNodes(node.nodes, [value, ...scopes], env);
        } else {
          out += renderNodes(node.elseNodes, scopes, env);
        }
        break;
      }
      case 'partial': {
        const depth = env.depth ?? 0;
        if (depth > 20) throw new TemplateError('partial 嵌套层数过深: ' + node.name, env.file);
        const compiled = env.partials(node.name);
        if (!compiled) throw new TemplateError('找不到 partial: ' + node.name, env.file);
        out += compiled.renderScopes(scopes, { ...env, depth: depth + 1 });
        break;
      }
      default:
        throw new TemplateError('未知节点类型: ' + node.type, env.file);
    }
  }
  return out;
}

export function compileTemplate(source, options = {}) {
  const file = options.file ?? '<string>';
  const root = parseTemplate(tokenize(source, file), file);
  const baseEnv = { partials: options.partials ?? (() => null), depth: 0, file };
  const renderScopes = (scopes, env = {}) => renderNodes(root.nodes, scopes, { ...baseEnv, ...env });
  return {
    file,
    render(data, env = {}) {
      return renderScopes([data ?? {}], env);
    },
    renderScopes,
  };
}

/**
 * 创建视图渲染器。模板文件放在 viewsDir，partial 放在 viewsDir/partials。
 */
export function createRenderer(options = {}) {
  const viewsDir = path.resolve(options.viewsDir);
  const partialsDir = options.partialsDir ?? 'partials';
  const defaultLayout = options.layout === undefined ? 'layout' : options.layout;
  const cache = new Map();

  const resolveViewFile = (name) => {
    const clean = String(name).replace(/^\/+/, '');
    if (!clean || clean.includes('..')) throw new TemplateError('非法的视图名称: ' + name);
    const file = path.resolve(viewsDir, clean.endsWith('.html') ? clean : clean + '.html');
    if (file !== viewsDir && !file.startsWith(viewsDir + path.sep)) throw new TemplateError('非法的视图名称: ' + name);
    return file;
  };

  const loadCompiled = (file) => {
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      throw new TemplateError('模板不存在', file);
    }
    const cached = cache.get(file);
    if (cached && cached.mtimeMs === stat.mtimeMs) return cached.compiled;
    const source = fs.readFileSync(file, 'utf8');
    const compiled = compileTemplate(source, {
      file,
      partials: (name) => {
        const clean = String(name).replace(/^\/+/, '');
        if (!clean || clean.includes('..')) throw new TemplateError('非法的 partial 名称: ' + name);
        const partialFile = path.resolve(viewsDir, partialsDir, clean.endsWith('.html') ? clean : clean + '.html');
        if (!partialFile.startsWith(path.resolve(viewsDir, partialsDir) + path.sep)) throw new TemplateError('非法的 partial 名称: ' + name);
        return loadCompiled(partialFile);
      },
    });
    cache.set(file, { mtimeMs: stat.mtimeMs, compiled });
    return compiled;
  };

  function render(name, data = {}, renderOptions = {}) {
    const layout = renderOptions.layout === undefined ? defaultLayout : renderOptions.layout;
    const page = loadCompiled(resolveViewFile(name));
    const body = page.render(data);
    if (!layout) return body;
    const layoutTemplate = loadCompiled(resolveViewFile(layout));
    return layoutTemplate.render({ ...data, body });
  }

  return { render, viewsDir, resolveViewFile };
}
