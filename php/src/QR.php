<?php
declare(strict_types=1);

/** 把 otpauth:// 链接渲染为二维码 data URL（composer require chillerlan/php-qrcode）。 */
function qr_data_url(string $text): string {
    $autoload = AURORA_PHP_ROOT . '/vendor/autoload.php';
    if (is_file($autoload)) {
        require_once $autoload;
        if (class_exists('chillerlan\\QRCode\\QRCode')) {
            try {
                $options = new \chillerlan\QRCode\QROptions(['outputBase64' => true, 'eccLevel' => 1]);
                $qrcode = new \chillerlan\QRCode\QRCode($options);
                return $qrcode->render($text);
            } catch (Throwable $e) {
                /* fall through */
            }
        }
    }
    // 降级：返回一个内联 SVG 提示（不依赖二维码库时仍可手动输入密钥）
    $svg = '<svg xmlns="http://www.w3.org/2000/svg" width="180" height="60"><rect width="100%" height="100%" fill="#fff"/><text x="10" y="35" font-size="12" fill="#666">请手动输入密钥</text></svg>';
    return 'data:image/svg+xml;base64,' . base64_encode($svg);
}
