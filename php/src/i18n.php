<?php
declare(strict_types=1);

const SUPPORTED_LOCALES = ['zh', 'en'];
const DEFAULT_LOCALE = 'zh';

function i18n_dictionary(string $locale): array {
    static $dicts = null;
    if ($dicts === null) {
        $dicts = [
            'zh' => [
                'a11y' => ['skip' => '跳到主要内容'],
                'nav' => ['homeAria' => 'Aurora ID 首页', 'mainAria' => '主导航', 'admin' => '管理后台', 'apps' => '我的应用', 'account' => '账户', 'logout' => '退出', 'login' => '登录', 'register' => '注册', 'langZh' => '中文', 'langEn' => 'English', 'langAria' => '切换界面语言'],
                'side' => ['aria' => '控制台导航', 'menu' => '控制台菜单', 'console' => '控制台', 'overview' => '概览', 'apps' => '我的应用', 'account' => '账户设置', 'activity' => '安全活动', 'docs' => '开发者文档', 'captcha' => '验证码验证器', 'admin' => '管理后台', 'home' => '返回首页', 'logout' => '退出登录'],
                'footer' => ['built' => '基于 PHP + MySQL 实现 · OAuth 2.0 / OpenID Connect', 'author' => '原作者', 'license' => '（禁止商用）'],
                'login' => ['title' => '登录', 'subtitle' => '使用你的 Aurora ID 账户', 'appContextPrefix' => '第三方应用', 'appContextSuffix' => '请求访问你的账户', 'email' => '邮箱', 'password' => '密码', 'passwordPlaceholder' => '输入你的密码', 'show' => '显示', 'submit' => '登录', 'noAccount' => '还没有账户？', 'createAccount' => '创建账户', 'forgot' => '忘记密码？', 'note' => 'Aurora ID 采用 OAuth 2.0 / OpenID Connect 标准协议，你的密码不会被共享给第三方应用。', 'captchaHint' => '检测到连续登录失败，请先完成安全验证：', 'captchaHintAlways' => '请完成安全验证后继续：', 'captchaTitle' => '请完成安全验证', 'captchaDrag' => '拖动滑块完成拼图', 'captchaPass' => '验证通过', 'captchaIdle' => '请完成安全验证', 'captchaDetect' => '正在检测浏览器环境…', 'captchaStatus' => '向右拖动滑块完成拼图', 'captchaRefresh' => '换一张验证码'],
                'register' => ['title' => '创建你的 Aurora ID 账户', 'subtitle' => '一个账户，畅享所有接入应用', 'name' => '姓名', 'namePlaceholder' => '你的姓名', 'email' => '邮箱', 'password' => '密码', 'passwordPlaceholder' => '至少 8 位，包含字母和数字', 'passwordHint' => '密码至少 8 位，需同时包含字母和数字。', 'password2' => '确认密码', 'password2Placeholder' => '再次输入密码', 'show' => '显示', 'submit' => '创建账户', 'hasAccount' => '已有账户？', 'login' => '登录', 'note' => '你的邮箱仅用于识别账户，Aurora ID 不会向第三方应用共享你的密码。'],
                'forgot' => ['title' => '找回密码', 'subtitle' => '输入你的注册邮箱，我们会发送重置链接。', 'email' => '邮箱', 'submit' => '发送重置链接', 'back' => '← 返回登录', 'notice' => '如果该邮箱已注册，我们已发送一封重置密码邮件，请查收（15 分钟内有效）。'],
                'reset' => ['title' => '重置密码', 'subtitle' => '请设置新密码（至少 8 位，需含字母和数字）。', 'password' => '新密码', 'password2' => '确认新密码', 'submit' => '设置新密码', 'back' => '← 返回登录'],
                'error' => ['title' => '请求未能完成', 'text' => '请求未能完成。你可以返回首页，或检查地址后重试。', 'code' => '错误代码：', 'home' => '返回首页'],
                'mfaLogin' => ['badge' => '两步验证', 'title' => '输入验证码', 'subtitlePrefix' => '请输入验证器应用为', 'subtitleSuffix' => '生成的 6 位动态码；也可以使用一个未使用过的恢复码。', 'codeLabel' => '6 位动态码或恢复码', 'placeholder' => '000000 或 XXXX-XXXX', 'submit' => '验证并登录', 'note' => '验证码每 30 秒更新一次；服务器与手机时间需保持同步。每个恢复码只能使用一次。', 'cancel' => '← 取消并返回登录'],
                'admin' => ['title' => 'Aurora ID 管理后台', 'welcome' => '欢迎您，', 'message' => '消息', 'console' => '前台', 'help' => '帮助', 'logout' => '退出', 'tabSystem' => '系统', 'tabUsers' => '用户', 'tabClients' => '客户端', 'tabAudit' => '审计', 'notice' => '关于管理后台安全操作的通知', 'navTitle' => '功能导航', 'menuOverview' => '系统概览', 'menuUsers' => '用户管理', 'menuClients' => '客户端管理', 'menuAudit' => '审计日志', 'menuConsole' => '返回前台', 'menuDocs' => '开发者文档', 'menuSettings' => '系统设置', 'themeClassic' => '经典', 'themeVivid' => '炫彩', 'footerTitle' => 'Aurora ID 管理后台'],
                'common' => ['copy' => '复制', 'back' => '返回', 'save' => '保存', 'cancel' => '取消', 'search' => '搜索', 'reset' => '重置'],
            ],
            'en' => [
                'a11y' => ['skip' => 'Skip to main content'],
                'nav' => ['homeAria' => 'Aurora ID home', 'mainAria' => 'Main navigation', 'admin' => 'Admin', 'apps' => 'My apps', 'account' => 'Account', 'logout' => 'Sign out', 'login' => 'Sign in', 'register' => 'Sign up', 'langZh' => '中文', 'langEn' => 'English', 'langAria' => 'Switch language'],
                'side' => ['aria' => 'Console navigation', 'menu' => 'Console menu', 'console' => 'Console', 'overview' => 'Overview', 'apps' => 'My apps', 'account' => 'Account settings', 'activity' => 'Security activity', 'docs' => 'Developer docs', 'captcha' => 'Captcha verifiers', 'admin' => 'Admin console', 'home' => 'Back to home', 'logout' => 'Sign out'],
                'footer' => ['built' => 'PHP + MySQL edition · OAuth 2.0 / OpenID Connect', 'author' => 'Original author', 'license' => ' (non-commercial)'],
                'login' => ['title' => 'Sign in', 'subtitle' => 'Use your Aurora ID account', 'appContextPrefix' => 'Application', 'appContextSuffix' => 'is requesting access to your account', 'email' => 'Email', 'password' => 'Password', 'passwordPlaceholder' => 'Enter your password', 'show' => 'Show', 'submit' => 'Sign in', 'noAccount' => 'No account yet?', 'createAccount' => 'Create account', 'forgot' => 'Forgot password?', 'note' => 'Aurora ID uses OAuth 2.0 / OpenID Connect. Your password is never shared with third-party apps.', 'captchaHint' => 'Too many failed attempts. Please complete the security check:', 'captchaHintAlways' => 'Please complete the security check to continue:', 'captchaTitle' => 'Verify you are human', 'captchaDrag' => 'Drag the slider to complete the puzzle', 'captchaPass' => 'Verified', 'captchaIdle' => 'Verify you are human', 'captchaDetect' => 'Checking your browser…', 'captchaStatus' => 'Drag the slider to complete the puzzle', 'captchaRefresh' => 'New challenge'],
                'register' => ['title' => 'Create your Aurora ID account', 'subtitle' => 'One account for every connected app', 'name' => 'Name', 'namePlaceholder' => 'Your name', 'email' => 'Email', 'password' => 'Password', 'passwordPlaceholder' => 'At least 8 characters, letters and numbers', 'passwordHint' => 'At least 8 characters, with both letters and numbers.', 'password2' => 'Confirm password', 'password2Placeholder' => 'Enter the password again', 'show' => 'Show', 'submit' => 'Create account', 'hasAccount' => 'Already have an account?', 'login' => 'Sign in', 'note' => 'Your email is only used to identify your account. Aurora ID never shares your password with third-party apps.'],
                'forgot' => ['title' => 'Reset your password', 'subtitle' => 'Enter your registered email and we will send a reset link.', 'email' => 'Email', 'submit' => 'Send reset link', 'back' => '← Back to sign in', 'notice' => 'If that email is registered, a password reset email has been sent (valid for 15 minutes).'],
                'reset' => ['title' => 'Set a new password', 'subtitle' => 'Choose a new password (at least 8 characters, letters and numbers).', 'password' => 'New password', 'password2' => 'Confirm new password', 'submit' => 'Set new password', 'back' => '← Back to sign in'],
                'error' => ['title' => 'Request failed', 'text' => 'The request could not be completed. Go back home or check the address and try again.', 'code' => 'Error code: ', 'home' => 'Back to home'],
                'mfaLogin' => ['badge' => 'Two-step verification', 'title' => 'Enter verification code', 'subtitlePrefix' => 'Enter the 6-digit code from your authenticator app for', 'subtitleSuffix' => 'or use an unused recovery code.', 'codeLabel' => '6-digit code or recovery code', 'placeholder' => '000000 or XXXX-XXXX', 'submit' => 'Verify and sign in', 'note' => 'Codes refresh every 30 seconds; keep your phone time in sync. Each recovery code works once.', 'cancel' => '← Cancel and back to sign in'],
                'admin' => ['title' => 'Aurora ID Admin', 'welcome' => 'Welcome,', 'message' => 'Messages', 'console' => 'Frontend', 'help' => 'Help', 'logout' => 'Sign out', 'tabSystem' => 'System', 'tabUsers' => 'Users', 'tabClients' => 'Clients', 'tabAudit' => 'Audit', 'notice' => 'Security notice for the admin console', 'navTitle' => 'Navigation', 'menuOverview' => 'Overview', 'menuUsers' => 'Users', 'menuClients' => 'Clients', 'menuAudit' => 'Audit log', 'menuConsole' => 'Back to frontend', 'menuDocs' => 'Developer docs', 'menuSettings' => 'Settings', 'themeClassic' => 'Classic', 'themeVivid' => 'Vivid', 'footerTitle' => 'Aurora ID Admin'],
                'common' => ['copy' => 'Copy', 'back' => 'Back', 'save' => 'Save', 'cancel' => 'Cancel', 'search' => 'Search', 'reset' => 'Reset'],
            ],
        ];
    }
    return $dicts[normalize_locale($locale)] ?? $dicts['zh'];
}
function normalize_locale(?string $value): string {
    $text = strtolower(trim((string)$value));
    return str_starts_with($text, 'en') ? 'en' : DEFAULT_LOCALE;
}
