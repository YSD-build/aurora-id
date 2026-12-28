<?php
declare(strict_types=1);

/**
 * 自研模板引擎（PHP 版，行为对齐 Node 版 src/framework/templates.js）：
 * 支持 {{ expr }} / {{{ expr }}}、{{#if}}/{{else if}}/{{else}}/{{/if}}、{{#unless}}、
 * {{#each}}（@index/@key/@first/@last/this/../）、{{#with}}、{{> partial}} 与 {{! 注释 }}。
 */
final class TemplateEngine {
    private string $viewsDir;
    private string $partialsDir;
    private string $defaultLayout;
    /** @var array<string,array> */
    private array $cache = [];

    public function __construct(string $viewsDir, string $layout = 'layout', string $partialsDir = 'partials') {
        $this->viewsDir = rtrim($viewsDir, '/');
        $this->defaultLayout = $layout;
        $this->partialsDir = $partialsDir;
    }

    public function render(string $view, array $data = [], array $options = []): string {
        $layout = $options['layout'] ?? $this->defaultLayout;
        $body = $this->renderFile($this->resolveView($view), $data);
        if ($layout === null || $layout === '') return $body;
        return $this->renderFile($this->resolveView($layout), array_merge($data, ['body' => $body]));
    }

    private function resolveView(string $name): string {
        $clean = ltrim($name, '/');
        if ($clean === '' || str_contains($clean, '..')) throw new RuntimeException('非法的视图名称: ' . $name);
        $file = $this->viewsDir . '/' . (str_ends_with($clean, '.html') ? $clean : $clean . '.html');
        if (!is_file($file)) throw new RuntimeException('模板不存在: ' . $file);
        return $file;
    }

    private function resolvePartial(string $name): ?string {
        $clean = ltrim($name, '/');
        if ($clean === '' || str_contains($clean, '..')) return null;
        $file = $this->viewsDir . '/' . $this->partialsDir . '/' . (str_ends_with($clean, '.html') ? $clean : $clean . '.html');
        return is_file($file) ? $file : null;
    }

    private function renderFile(string $file, array $data): string {
        $compiled = $this->compiled($file);
        return $this->renderNodes($compiled, [$data]);
    }

    private function compiled(string $file): array {
        if (isset($this->cache[$file])) return $this->cache[$file];
        $source = (string)file_get_contents($file);
        $nodes = $this->parse($this->tokenize($source));
        return $this->cache[$file] = $nodes;
    }

    private function tokenize(string $source): array {
        $tokens = [];
        $index = 0;
        $length = strlen($source);
        while ($index < $length) {
            $open = strpos($source, '{{', $index);
            if ($open === false) { $tokens[] = ['type' => 'text', 'value' => substr($source, $index)]; break; }
            if ($open > $index) $tokens[] = ['type' => 'text', 'value' => substr($source, $index, $open - $index)];
            if (substr($source, $open, 3) === '{{{') {
                $close = strpos($source, '}}}', $open + 3);
                if ($close === false) throw new RuntimeException('未闭合的 {{{ 标签');
                $tokens[] = ['type' => 'raw', 'value' => trim(substr($source, $open + 3, $close - $open - 3))];
                $index = $close + 3;
                continue;
            }
            $close = strpos($source, '}}', $open + 2);
            if ($close === false) throw new RuntimeException('未闭合的 {{ 标签');
            $tokens[] = ['type' => 'tag', 'value' => trim(substr($source, $open + 2, $close - $open - 2))];
            $index = $close + 2;
        }
        return $tokens;
    }

    private function parse(array $tokens): array {
        $index = 0;
        $stop = null;
        return $this->parseSeq($tokens, $index, null, $stop);
    }

    /**
     * 递归下降解析节点序列，直到遇到指定的闭合/分支标签（不消费该标签）。
     * @return array{0: array, 1: ?array} [nodes, 遇到的标签] —— 这里通过引用返回停止标签
     */
    private function parseSeq(array $tokens, int &$index, $stopTag, ?array &$stopToken): array {
        $nodes = [];
        $count = count($tokens);
        while ($index < $count) {
            $token = $tokens[$index];
            if ($token['type'] === 'text') { $nodes[] = ['type' => 'text', 'value' => $token['value']]; $index++; continue; }
            if ($token['type'] === 'raw') { $nodes[] = ['type' => 'raw', 'expr' => $token['value']]; $index++; continue; }
            $content = $token['value'];
            if ($content === '' || str_starts_with($content, '!')) { $index++; continue; }
            if (str_starts_with($content, '>')) {
                $nodes[] = ['type' => 'partial', 'name' => trim(substr($content, 1))];
                $index++;
                continue;
            }
            if (str_starts_with($content, '/')) {
                $tag = substr(trim($content), 1);
                if ($stopTag !== null && in_array($tag, (array)$stopTag, true)) {
                    $stopToken = $token;
                    return $nodes;
                }
                throw new RuntimeException('多余的闭合标签: {{' . $content . '}}');
            }
            if ($content === 'else' || str_starts_with($content, 'else ')) {
                if ($stopTag !== null) { $stopToken = $token; return $nodes; }
                throw new RuntimeException('{{else}} 不在块内');
            }
            if (str_starts_with($content, '#')) {
                if (!preg_match('/^#(if|unless|each|with)\b\s*([\s\S]*)$/', $content, $m)) throw new RuntimeException('无法识别的块标签: {{' . $content . '}}');
                $kind = $m[1]; $expr = trim($m[2]);
                if ($expr === '') throw new RuntimeException('{{#' . $kind . '}} 缺少表达式');
                if ($kind === 'if' || $kind === 'unless') {
                    $node = ['type' => 'if', 'branches' => [], 'elseNodes' => []];
                    $closed = false;
                    while (true) {
                        $branch = ['cond' => $expr, 'negate' => $kind === 'unless', 'nodes' => []];
                        $index++; // 消费 #if / else if
                        $stop = null;
                        $branch['nodes'] = $this->parseSeq($tokens, $index, [$kind, 'if', 'else'], $stop);
                        $node['branches'][] = $branch;
                        if ($stop === null) throw new RuntimeException('块未闭合: {{#' . $kind . '}}');
                        if (($stop['type'] ?? '') === 'tag' && str_starts_with($stop['value'], 'else if')) {
                            $expr = trim(substr($stop['value'], 8));
                            if ($expr === '') throw new RuntimeException('{{else if}} 缺少条件');
                            continue; // index 仍指向 else if，下轮开头 ++ 消费
                        }
                        if (($stop['type'] ?? '') === 'tag' && $stop['value'] === 'else') {
                            $index++; // 消费 else
                            $stop2 = null;
                            $node['elseNodes'] = $this->parseSeq($tokens, $index, [$kind, 'if'], $stop2);
                            if ($stop2 === null) throw new RuntimeException('块未闭合: {{#' . $kind . '}}');
                            $index++; // 消费 /if
                            $closed = true;
                            break;
                        }
                        // /if
                        $index++; // 消费 /if
                        $closed = true;
                        break;
                    }
                    if (!$closed) throw new RuntimeException('块未闭合: {{#' . $kind . '}}');
                    $nodes[] = $node;
                    continue;
                }
                // each / with
                $node = ['type' => $kind, 'expr' => $expr, 'nodes' => [], 'elseNodes' => []];
                $index++; // 消费 #each/#with
                $stop = null;
                $node['nodes'] = $this->parseSeq($tokens, $index, [$kind], $stop);
                if ($stop === null) throw new RuntimeException('块未闭合: {{#' . $kind . '}}');
                if (($stop['type'] ?? '') === 'tag' && $stop['value'] === 'else') {
                    $index++;
                    $stop2 = null;
                    $node['elseNodes'] = $this->parseSeq($tokens, $index, [$kind], $stop2);
                    if ($stop2 === null) throw new RuntimeException('块未闭合: {{#' . $kind . '}}');
                }
                $index++; // 消费 /each 或 /with
                $nodes[] = $node;
                continue;
            }
            $nodes[] = ['type' => 'output', 'expr' => $content];
            $index++;
        }
        if ($stopTag !== null) return $nodes;
        return $nodes;
    }

    private function renderNodes(array $nodes, array $scopes): string {
        $out = '';
        foreach ($nodes as $node) {
            switch ($node['type']) {
                case 'text': $out .= $node['value']; break;
                case 'raw': $out .= $this->stringify($this->lookup($node['expr'], $scopes)); break;
                case 'output': $out .= htmlspecialchars($this->stringify($this->lookup($node['expr'], $scopes)), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8'); break;
                case 'if':
                    $matched = false;
                    foreach ($node['branches'] as $branch) {
                        $value = $this->lookup($branch['cond'], $scopes);
                        if ($branch['negate']) $value = !$this->truthy($value);
                        else $value = $this->truthy($value);
                        if ($value) { $out .= $this->renderNodes($branch['nodes'], $scopes); $matched = true; break; }
                    }
                    if (!$matched) $out .= $this->renderNodes($node['elseNodes'], $scopes);
                    break;
                case 'each':
                    $list = $this->lookup($node['expr'], $scopes);
                    $entries = [];
                    if (is_array($list)) {
                        foreach ($list as $k => $v) $entries[] = [$k, $v];
                    }
                    if (!$entries) { $out .= $this->renderNodes($node['elseNodes'], $scopes); break; }
                    $total = count($entries);
                    $i = 0;
                    foreach ($entries as [$key, $item]) {
                        $frame = ['@index' => $i, '@key' => $key, '@first' => $i === 0, '@last' => $i === $total - 1];
                        if (is_array($item) && !array_is_list($item)) $frame = array_merge($frame, $item);
                        elseif (is_array($item)) {
                            // 索引数组项：当作列表/对象；同时保留 this
                            $frame = array_merge($frame, $item);
                        } else {
                            $frame['__primitive'] = true;
                            $frame['this'] = $item;
                        }
                        $out .= $this->renderNodes($node['nodes'], array_merge([$frame], $scopes));
                        $i++;
                    }
                    break;
                case 'with':
                    $value = $this->lookup($node['expr'], $scopes);
                    if ($value !== null && $value !== true && $value !== false) $out .= $this->renderNodes($node['nodes'], array_merge([is_array($value) ? $value : ['this' => $value]], $scopes));
                    else $out .= $this->renderNodes($node['elseNodes'], $scopes);
                    break;
                case 'partial':
                    $file = $this->resolvePartial($node['name']);
                    if (!$file) throw new RuntimeException('找不到 partial: ' . $node['name']);
                    $out .= $this->renderNodes($this->compiled($file), $scopes);
                    break;
            }
        }
        return $out;
    }

    private function truthy($value): bool {
        if ($value === null || $value === false) return false;
        if (is_array($value)) return true; // JS 中 [] / {} 为真
        if (is_string($value)) return $value !== '';
        if (is_int($value) || is_float($value)) return $value != 0;
        return (bool)$value;
    }

    private function stringify($value): string {
        if ($value === null) return '';
        if (is_bool($value)) return $value ? 'true' : 'false';
        if (is_array($value)) {
            $parts = [];
            foreach ($value as $v) $parts[] = $this->stringify($v);
            return implode(', ', $parts);
        }
        return (string)$value;
    }

    private function lookup(string $expr, array $scopes) {
        $text = trim($expr);
        if ($text === '') return null;
        if ($text === 'true') return true;
        if ($text === 'false') return false;
        if ($text === 'null') return null;
        if ($text === 'undefined') return null;
        if (preg_match('/^-?\d+(?:\.\d+)?$/', $text)) return $text + 0;
        if (preg_match('/^([\'"])([\s\S]*)\1$/', $text, $m)) return $m[2];

        $depth = 0;
        while (str_starts_with($text, '../')) { $depth++; $text = substr($text, 3); }
        if ($depth >= count($scopes)) return null;
        $frames = array_slice($scopes, $depth);
        $top = $frames[0];
        if ($text === 'this') return $this->primitiveOf($top);
        if (str_starts_with($text, 'this.')) return $this->getPath($this->primitiveOf($top), substr($text, 5));
        if (str_starts_with($text, '@')) return $this->getPath($top, $text);

        $parts = explode('.', $text);
        $head = array_shift($parts);
        foreach ($frames as $frame) {
            if (is_array($frame) && array_key_exists($head, $frame)) {
                return $this->getPath($frame[$head], implode('.', $parts));
            }
        }
        return null;
    }

    private function primitiveOf($frame) {
        if (is_array($frame) && !empty($frame['__primitive'])) return $frame['this'] ?? null;
        return $frame;
    }

    private function getPath($value, string $path) {
        if ($path === '') return $value;
        foreach (explode('.', $path) as $key) {
            if ($value === null) return null;
            if ($key === 'length' && (is_array($value) || is_string($value))) { $value = count($value); continue; }
            if ($key === 'this') { $value = $this->primitiveOf($value); continue; }
            if (is_array($value) && array_key_exists($key, $value)) $value = $value[$key];
            elseif (is_object($value) && isset($value->$key)) $value = $value->$key;
            else return null;
        }
        return $value;
    }
}
