<?php
declare(strict_types=1);

final class HttpError extends RuntimeException {
    public int $status;
    public string $errorCode;
    public array $headers;
    public function __construct(int $status, string $message, array $options = []) {
        parent::__construct($message);
        $this->status = $status;
        $this->errorCode = $options['code'] ?? 'error';
        $this->headers = $options['headers'] ?? [];
    }
}

final class Context {
    public string $method;
    public string $path;
    public array $query = [];
    public array $queryAll = [];
    public array $body = [];
    public array $params = [];
    public string $ip;
    public array $state = [];
    public array $locals = [];
    public array $cookiesIn;
    /** @var array<string,array{value:string,options:array}> */
    public array $cookiesOut = [];
    public array $headersOut = [];
    public int $status = 200;
    public string $responseBody = '';
    public bool $responded = false;
    public string $contentType = 'text/html; charset=utf-8';
    public ?TemplateEngine $engine;
    public ?string $renderLayout = null;
    public array $config;
    public array $deps;
    private string $rawQuery;
    private string $rawBody;
    private string $requestUri;

    public function __construct(string $method, string $requestUri, array $get, string $rawQuery, array $cookies, string $rawBody, array $config, array $deps, ?TemplateEngine $engine) {
        $this->method = strtoupper($method);
        $this->requestUri = $requestUri;
        $this->path = rawurldecode((string)(parse_url($requestUri, PHP_URL_PATH) ?? '/'));
        if ($this->path === '') $this->path = '/';
        $this->query = $get;
        $this->rawQuery = $rawQuery;
        foreach (explode('&', $rawQuery) as $pair) {
            if ($pair === '') continue;
            $kv = explode('=', $pair, 2);
            $k = urldecode($kv[0]);
            $this->queryAll[$k][] = urldecode($kv[1] ?? '');
        }
        $this->cookiesIn = $cookies;
        $this->rawBody = $rawBody;
        $this->config = $config;
        $this->deps = $deps;
        $this->engine = $engine;
        $this->ip = $this->resolveIp($deps['server'] ?? []);
    }

    private function resolveIp(array $server): string {
        $trust = !empty($this->config['security']['trust_proxy']);
        if ($trust) {
            $real = $server['HTTP_X_REAL_IP'] ?? '';
            if ($real !== '') return trim(explode(',', $real)[0]);
            $fwd = $server['HTTP_X_FORWARDED_FOR'] ?? '';
            if ($fwd !== '') return trim(explode(',', $fwd)[0]);
        }
        return (string)($server['REMOTE_ADDR'] ?? '127.0.0.1');
    }

    public function header(string $name): ?string {
        $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
        if (isset($_SERVER[$key])) return (string)$_SERVER[$key];
        $map = ['content-type' => 'CONTENT_TYPE', 'content-length' => 'CONTENT_LENGTH'];
        $k = $map[strtolower($name)] ?? null;
        if ($k && isset($_SERVER[$k])) return (string)$_SERVER[$k];
        return null;
    }

    public function cookie(string $name): ?string {
        return $this->cookiesIn[$name] ?? null;
    }

    public function query(string $name, ?string $default = null): ?string {
        $v = $this->query[$name] ?? $default;
        return is_array($v) ? (string)($v[0] ?? $default) : $v;
    }

    public function queryAll(string $name): array {
        return $this->queryAll[$name] ?? [];
    }

    public function body(): array {
        return $this->body;
    }

    public function set(string $name, string $value): void {
        $this->headersOut[$name] = $value;
    }

    public function setHeader(string $name, string $value): void { $this->set($name, $value); }

    public function setCookie(string $name, string $value, array $options = []): void {
        $this->cookiesOut[$name] = ['value' => $value, 'options' => $options];
    }

    public function clearCookie(string $name, array $options = []): void {
        $this->cookiesOut[$name] = ['value' => '', 'options' => array_merge($options, ['maxAge' => 0])];
    }

    public function json($data, int $status = 200): void {
        $this->status = $status;
        $this->contentType = 'application/json; charset=utf-8';
        $this->responseBody = json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRESERVE_ZERO_FRACTION);
        $this->set('Cache-Control', 'no-store');
        $this->responded = true;
    }

    public function html(string $markup, int $status = 200): void {
        $this->status = $status;
        $this->contentType = 'text/html; charset=utf-8';
        $this->responseBody = $markup;
        $this->set('Cache-Control', 'no-store');
        $this->responded = true;
    }

    public function text(string $content, int $status = 200): void {
        $this->status = $status;
        $this->contentType = 'text/plain; charset=utf-8';
        $this->responseBody = $content;
        $this->set('Cache-Control', 'no-store');
        $this->responded = true;
    }

    public function emptyResponse(int $status = 204): void {
        $this->status = $status;
        $this->responseBody = '';
        $this->responded = true;
    }

    public function redirect(string $location, int $status = 302): void {
        $this->status = $status;
        $this->set('Location', $location);
        $this->contentType = 'text/html; charset=utf-8';
        $this->responseBody = '<a href="' . htmlspecialchars($location, ENT_QUOTES, 'UTF-8') . '">跳转</a>';
        $this->responded = true;
    }

    public function renderPage(string $view, array $data = [], array $options = []): void {
        if ($this->engine === null) throw new RuntimeException('模板引擎未初始化');
        $data = array_merge($this->locals, $data);
        $markup = $this->engine->render($view, $data, ['layout' => $options['layout'] ?? null]);
        $this->html($markup, $options['status'] ?? 200);
    }

    /** 发送响应（PHP 输出层） */
    public function send(): void {
        if (!headers_sent()) {
            http_response_code($this->status);
            header('Content-Type: ' . $this->contentType);
            foreach ($this->headersOut as $k => $v) header($k . ': ' . $v, true);
            foreach ($this->cookiesOut as $name => $c) {
                $o = $c['options'];
                $expires = isset($o['maxAge']) ? time() + (int)$o['maxAge'] : 0;
                if (isset($o['maxAge']) && (int)$o['maxAge'] === 0) $expires = time() - 3600;
                setcookie($name, $c['value'], [
                    'expires' => $expires,
                    'path' => $o['path'] ?? '/',
                    'secure' => (bool)($o['secure'] ?? false),
                    'httponly' => (bool)($o['httpOnly'] ?? true),
                    'samesite' => $o['sameSite'] ?? 'Lax',
                ]);
            }
        }
        echo $this->responseBody;
    }
}

final class Router {
    /** @var array<int,array{method:string,pattern:string,regex:string,keys:string[],handler:callable}> */
    private array $routes = [];
    public function add(string $method, string $pattern, callable $handler): void {
        $normalized = '/' . trim($pattern, '/');
        if ($normalized === '/') $normalized = '/';
        $keys = [];
        $regex = '';
        $parts = preg_split('/(:[A-Za-z_][A-Za-z0-9_]*)/', $normalized, -1, PREG_SPLIT_DELIM_CAPTURE);
        foreach ($parts as $i => $part) {
            if ($i % 2 === 0) {
                $regex .= preg_quote($part, '#');
            } else {
                $key = substr($part, 1);
                $keys[] = $key;
                $regex .= '(?P<' . $key . '>[^/]+)';
            }
        }
        $this->routes[] = ['method' => strtoupper($method), 'pattern' => $normalized, 'regex' => '#^' . $regex . '$#', 'keys' => $keys, 'handler' => $handler];
    }
    public function get(string $p, callable $h): void { $this->add('GET', $p, $h); }
    public function post(string $p, callable $h): void { $this->add('POST', $p, $h); }
    public function options(string $p, callable $h): void { $this->add('OPTIONS', $p, $h); }
    public function dispatch(Context $ctx): void {
        $allowed = [];
        foreach ($this->routes as $route) {
            if (!preg_match($route['regex'], $ctx->path, $m)) continue;
            if ($route['method'] !== $ctx->method && !($ctx->method === 'HEAD' && $route['method'] === 'GET')) {
                $allowed[$route['method']] = true;
                continue;
            }
            $params = [];
            foreach ($route['keys'] as $key) $params[$key] = rawurldecode($m[$key] ?? '');
            $ctx->params = $params;
            ($route['handler'])($ctx);
            return;
        }
        if ($allowed) {
            $ctx->set('Allow', implode(', ', array_keys($allowed)));
            if ($ctx->method === 'OPTIONS') { $ctx->emptyResponse(204); return; }
            throw new HttpError(405, '请求方法不被允许', ['code' => 'method_not_allowed']);
        }
        throw new HttpError(404, '页面不存在', ['code' => 'not_found']);
    }
}

final class App {
    /** @var callable[] */
    private array $middlewares = [];
    public Router $router;
    /** @var callable */
    public $errorHandler;
    public function __construct() { $this->router = new Router(); }
    public function use(callable $mw): void { $this->middlewares[] = $mw; }
    public function get(string $p, callable $h): void { $this->router->get($p, $h); }
    public function post(string $p, callable $h): void { $this->router->post($p, $h); }
    public function options(string $p, callable $h): void { $this->router->options($p, $h); }
    public function handle(Context $ctx): void {
        try {
            $index = 0;
            $next = function () use (&$index, $ctx, &$next) {
                if ($index < count($this->middlewares)) {
                    $mw = $this->middlewares[$index++];
                    $mw($ctx, $next);
                    return;
                }
                $this->router->dispatch($ctx);
            };
            $next();
        } catch (Throwable $e) {
            ($this->errorHandler)($ctx, $e);
        }
    }
}
