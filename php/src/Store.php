<?php
declare(strict_types=1);

/**
 * MySQL 文档-关系混合存储：每张集合表使用显式列，数组/对象字段用 JSON 列保存。
 * API 设计对齐原 Node 版 Store（get/find/findOne/insert/update/remove/removeWhere）。
 */
final class Store {
    /** @var array<string,array{table:string,json:string[],bool:string[]}> */
    private const DEFS = [
        'users' => ['table' => 'users', 'json' => ['mfa'], 'bool' => ['emailVerified', 'disabled']],
        'clients' => ['table' => 'clients', 'json' => ['redirectUris', 'postLogoutRedirectUris', 'scopes', 'clientSecrets'], 'bool' => ['isPublic', 'disabled']],
        'sessions' => ['table' => 'sessions', 'json' => ['amr', 'flash'], 'bool' => []],
        'authCodes' => ['table' => 'auth_codes', 'json' => ['scopes', 'amr'], 'bool' => []],
        'authRequests' => ['table' => 'auth_requests', 'json' => ['scopes', 'prompt'], 'bool' => []],
        'refreshTokens' => ['table' => 'refresh_tokens', 'json' => ['scopes', 'amr', 'accessJtis'], 'bool' => []],
        'consents' => ['table' => 'consents', 'json' => ['scopes'], 'bool' => []],
        'auditLogs' => ['table' => 'audit_logs', 'json' => [], 'bool' => []],
        'revokedJtis' => ['table' => 'revoked_jtis', 'json' => [], 'bool' => []],
        'emailTokens' => ['table' => 'email_tokens', 'json' => ['scopes'], 'bool' => []],
        'resetTokens' => ['table' => 'reset_tokens', 'json' => ['scopes'], 'bool' => []],
        'captchaChallenges' => ['table' => 'captcha_challenges', 'json' => ['chars', 'icons', 'sequence', 'preVerifiedAnswer'], 'bool' => []],
        'captchaVerifiers' => ['table' => 'captcha_verifiers', 'json' => ['settings'], 'bool' => ['system']],
        'captchaUsages' => ['table' => 'captcha_usages', 'json' => [], 'bool' => []],
        'mfaSetups' => ['table' => 'mfa_setups', 'json' => [], 'bool' => []],
        'mfaLogins' => ['table' => 'mfa_logins', 'json' => [], 'bool' => []],
        'rateLimits' => ['table' => 'rate_limits', 'json' => [], 'bool' => []],
        'settings' => ['table' => 'settings', 'json' => [], 'bool' => ['requireMfa']],
        'webauthnCredentials' => ['table' => 'webauthn_credentials', 'json' => ['data'], 'bool' => []],
        'webauthnChallenges' => ['table' => 'webauthn_challenges', 'json' => ['data'], 'bool' => []],
    ];

    private PDO $pdo;
    /** @var array<string,array<string,array>> */
    private array $cache = [];
    private array $loaded = [];

    public function __construct(PDO $pdo) { $this->pdo = $pdo; }

    public static function connect(array $db): PDO {
        $dsn = sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', $db['host'], $db['port'], $db['name'], $db['charset']);
        $pdo = new PDO($dsn, $db['user'], $db['pass'], [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        return $pdo;
    }

    public function pdo(): PDO { return $this->pdo; }

    private function def(string $name): array {
        if (!isset(self::DEFS[$name])) throw new InvalidArgumentException("未知集合: {$name}");
        return self::DEFS[$name];
    }

    private function load(string $name): void {
        if (isset($this->loaded[$name])) return;
        $def = $this->def($name);
        $rows = $this->pdo->query('SELECT * FROM `' . $def['table'] . '`')->fetchAll();
        $byId = [];
        foreach ($rows as $row) {
            $doc = $this->hydrate($name, $row);
            $byId[$doc['id']] = $doc;
        }
        $this->cache[$name] = $byId;
        $this->loaded[$name] = true;
    }

    private function hydrate(string $name, array $row): array {
        $def = $this->def($name);
        foreach ($def['json'] as $field) {
            if (array_key_exists($field, $row)) {
                $raw = $row[$field];
                $row[$field] = ($raw === null || $raw === '') ? null : json_decode((string)$raw, true);
            }
        }
        foreach ($def['bool'] as $field) {
            if (array_key_exists($field, $row)) $row[$field] = (bool)(int)$row[$field];
        }
        if (array_key_exists('exp', $row) && $row['exp'] !== null) $row['exp'] = (int)$row['exp'];
        if (array_key_exists('start', $row) && $row['start'] !== null) $row['start'] = (int)$row['start'];
        if (array_key_exists('count', $row) && $row['count'] !== null) $row['count'] = (int)$row['count'];
        if (array_key_exists('attempts', $row) && $row['attempts'] !== null) $row['attempts'] = (int)$row['attempts'];
        return $row;
    }

    private function encode(string $name, array $doc): array {
        $def = $this->def($name);
        $tableCols = $this->columnsOf($def['table']);
        $out = [];
        foreach ($doc as $key => $value) {
            if (!in_array($key, $tableCols, true)) continue;
            if (in_array($key, $def['json'], true)) {
                $out[$key] = $value === null ? null : json_encode($value, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            } elseif (in_array($key, $def['bool'], true)) {
                $out[$key] = $value ? 1 : 0;
            } else {
                $out[$key] = $value;
            }
        }
        return $out;
    }

    /** @var array<string,string[]> */
    private array $colCache = [];
    private function columnsOf(string $table): array {
        if (isset($this->colCache[$table])) return $this->colCache[$table];
        $cols = [];
        foreach ($this->pdo->query('SHOW COLUMNS FROM `' . $table . '`')->fetchAll() as $row) $cols[] = $row['Field'];
        return $this->colCache[$table] = $cols;
    }

    public function all(string $name): array {
        $this->load($name);
        return array_values($this->cache[$name]);
    }

    public function count(string $name): int {
        $this->load($name);
        return count($this->cache[$name]);
    }

    public function get(string $name, ?string $id): ?array {
        if ($id === null || $id === '') return null;
        $this->load($name);
        return $this->cache[$name][$id] ?? null;
    }

    public function find(string $name, callable $predicate): array {
        $this->load($name);
        $out = [];
        foreach ($this->cache[$name] as $doc) if ($predicate($doc)) $out[] = $doc;
        return $out;
    }

    public function findOne(string $name, callable $predicate): ?array {
        $this->load($name);
        foreach ($this->cache[$name] as $doc) if ($predicate($doc)) return $doc;
        return null;
    }

    public function insert(string $name, array $doc): array {
        $def = $this->def($name);
        $doc['id'] = $doc['id'] ?? uuid_v4();
        $doc['createdAt'] = $doc['createdAt'] ?? now_iso();
        $encoded = $this->encode($name, $doc);
        $cols = array_keys($encoded);
        $sql = 'INSERT INTO `' . $def['table'] . '` (`' . implode('`,`', $cols) . '`) VALUES (' . implode(',', array_fill(0, count($cols), '?')) . ')';
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute(array_values($encoded));
        $this->load($name);
        $full = $this->hydrate($name, $this->findRow($def['table'], $doc['id']));
        $this->cache[$name][$full['id']] = $full;
        return $full;
    }

    public function update(string $name, string $id, $patch): ?array {
        $current = $this->get($name, $id);
        if (!$current) return null;
        $changes = is_callable($patch) ? $patch($current) : $patch;
        $doc = array_merge($current, $changes, ['updatedAt' => now_iso()]);
        $this->persist($name, $doc);
        $this->cache[$name][$id] = $doc;
        return $doc;
    }

    public function remove(string $name, string $id): bool {
        $def = $this->def($name);
        $this->load($name);
        if (!isset($this->cache[$name][$id])) return false;
        $stmt = $this->pdo->prepare('DELETE FROM `' . $def['table'] . '` WHERE id = ?');
        $stmt->execute([$id]);
        unset($this->cache[$name][$id]);
        return true;
    }

    public function removeWhere(string $name, callable $predicate): int {
        $this->load($name);
        $ids = [];
        foreach ($this->cache[$name] as $doc) if ($predicate($doc)) $ids[] = $doc['id'];
        if (!$ids) return 0;
        $def = $this->def($name);
        $stmt = $this->pdo->prepare('DELETE FROM `' . $def['table'] . '` WHERE id = ?');
        foreach ($ids as $id) { $stmt->execute([$id]); unset($this->cache[$name][$id]); }
        return count($ids);
    }

    private function findRow(string $table, string $id): array {
        $stmt = $this->pdo->prepare('SELECT * FROM `' . $table . '` WHERE id = ?');
        $stmt->execute([$id]);
        return $stmt->fetch() ?: [];
    }

    private function persist(string $name, array $doc): void {
        $def = $this->def($name);
        $encoded = $this->encode($name, $doc);
        unset($encoded['id']);
        $sets = [];
        foreach (array_keys($encoded) as $col) $sets[] = '`' . $col . '` = ?';
        $sql = 'UPDATE `' . $def['table'] . '` SET ' . implode(', ', $sets) . ' WHERE id = ?';
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute([...array_values($encoded), $doc['id']]);
    }
}

function uuid_v4(): string {
    $data = random_bytes(16);
    $data[6] = chr((ord($data[6]) & 0x0f) | 0x40);
    $data[8] = chr((ord($data[8]) & 0x3f) | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
}
