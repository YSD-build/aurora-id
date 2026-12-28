<?php
declare(strict_types=1);

/** 清理过期数据（会话、授权码、授权请求、刷新令牌、jti、验证码用量/挑战、MFA 临时记录）。 */
function cleanup_expired(Store $store, ?int $now = null): array {
    $now = $now ?? time();
    $removed = [];
    $removed['sessions'] = $store->removeWhere('sessions', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['authCodes'] = $store->removeWhere('authCodes', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['authRequests'] = $store->removeWhere('authRequests', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['refreshTokens'] = $store->removeWhere('refreshTokens', function ($i) use ($now) {
        if (strtotime((string)$i['expiresAt']) <= $now) return true;
        if (!empty($i['revokedAt']) && strtotime((string)$i['revokedAt']) + 86400 <= $now) return true;
        return false;
    });
    $removed['revokedJtis'] = $store->removeWhere('revokedJtis', fn($i) => (int)($i['exp'] ?? 0) <= $now - 3600);
    $removed['captchaUsages'] = $store->removeWhere('captchaUsages', fn($i) => strtotime((string)($i['at'] ?? '')) + 30 * 86400 <= $now);
    $removed['captchaChallenges'] = $store->removeWhere('captchaChallenges', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['mfaSetups'] = $store->removeWhere('mfaSetups', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['mfaLogins'] = $store->removeWhere('mfaLogins', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['emailTokens'] = $store->removeWhere('emailTokens', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    $removed['resetTokens'] = $store->removeWhere('resetTokens', fn($i) => strtotime((string)$i['expiresAt']) <= $now);
    return $removed;
}

/** 开发/演示环境的邮件发送：写入 data/mail.log（生产环境请接入 SMTP 或邮件服务）。 */
function send_mail(array $message): void {
    $dir = aurora_config()['paths']['data'];
    @mkdir($dir, 0700, true);
    $line = '[' . now_iso() . '] to=' . ($message['to'] ?? '') . ' subject=' . ($message['subject'] ?? '') . "\n" . ($message['text'] ?? '') . "\n---\n";
    @file_put_contents(rtrim($dir, '/') . '/mail.log', $line, FILE_APPEND);
    @chmod(rtrim($dir, '/') . '/mail.log', 0600);
}
