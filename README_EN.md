# Aurora ID — OAuth 2.0 / OpenID Connect SSO System

Aurora ID is a **zero-dependency**, **self-built Web framework** (Aurora Web Kit) implementation of an OAuth 2.0 authorization server and OpenID Connect 1.0 identity provider using only Node.js built-in modules. It provides a Google-style login, consent, account center and developer console experience — sign in once and securely access all connected applications (SSO).

> **License**: [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/) (Attribution–NonCommercial–ShareAlike). Source repository: <https://github.com/YSD-build/aurora-id>.

## Features

### Authentication & accounts
- Email + password registration/login with scrypt password hashing
- Server-side sessions (HttpOnly + SameSite=Lax cookies), session fixation protection
- Double-submit CSRF protection, open-redirect protection
- Account center: profile, authorized apps, recent activity, revoke access
- Email verification and password reset (pluggable mailer, console logger by default)

### OAuth 2.0 / OpenID Connect (Google-style endpoints)
- Discovery document, authorization endpoint (code + PKCE S256), consent
- Token endpoint: authorization_code, refresh_token (rotation + reuse detection), **client_credentials**
- RS256 ID Token / Access Token, JWKS with key rotation
- UserInfo (scope-filtered), RFC 7009 revocation, RFC 7662 introspection
- RP-initiated logout, prompt values (none/login/consent/select_account)
- RFC 7591 dynamic client registration

### Two-factor authentication & login protection
- TOTP two-factor authentication (RFC 6238, 30s/SHA1/6 digits) with 8 one-time recovery codes (hashed), enable/disable wizard at `/account/mfa`, two-step login at `/login/mfa`
- Adaptive slider captcha on the main login after 3 failed attempts per IP; rate limits on captcha endpoints and registration / password-reset / email-verification forms

### Built-in login captcha
- Aurora ID has its own system verifier (`cvk_aurora_login`, no user quota, secret never exposed); login and registration both use it
- Login captcha policy defaults to `always` (`LOGIN_CAPTCHA_MODE=always|after_failures|off`); admins can switch policy, challenge type (slider / click / icon / rotate / math) and difficulty 1-5 under `/admin/settings`
- Five challenge types: slider puzzle, text click (3 targets + distractor chars), icon click, rotate-to-upright and arithmetic

### Open Captcha API
- Public API docs at `/captcha-api` (no login required): endpoints, five challenge types, response/answer formats, error codes and copyable samples
- Two integration modes: server-side (`keyId + keySecret`) or browser-direct (`keyId` + verifier `allowedOrigins` CORS allow-list, no secret). Browser-direct requests are authenticated by the `Origin` header and receive CORS headers; `OPTIONS` preflight is allowed only for origins on a verifier allow-list
- The frontend component supports `data-key-id` / `data-client-id`; the verifier form lets you configure allowed browser origins; `/openapi.json` documents all five types and preflight

### Security hardening
- TOTP secrets encrypted at rest with AES-256-GCM (master key from `MFA_ENCRYPTION_KEY` or auto-generated `data/.mfa-key`, mode 600); legacy plaintext secrets migrated on boot
- Rate-limit and login-failure counters persisted in the store (`rateLimits`), surviving restarts and shared across instances
- Sessions bound to a User-Agent fingerprint and invalidated when it changes
- Recovery-code count shown with low/exhausted warnings
- Login captcha triggered per IP + account so colleagues behind one NAT are not affected

### Admin console, OIDC context & logout federation
- Admin console (`/admin`, role-gated) with its own OA-style layout (`layout-admin.html` + `admin.css`): blue gradient top bar with tabs, left feature navigation, green-header panels, colored stat tiles and compact data tables — fully decoupled from the user-facing console
- Overview, user management (search/disable/enable/force-logout/grant-admin), client management, searchable audit log. Admins from `ADMIN_EMAILS`
- ID Token now carries `amr` / `acr`; `acr_values=urn:aurora-id:acr:mfa` is honored with `unmet_authentication_requirements`
- Dynamically registered (RFC 7591) clients can be claimed at `/apps/claim` with their client credentials
- OIDC Back-Channel and Front-Channel Logout: signed `logout_token` POSTed to registered URIs on logout

### Developer console
- Sidebar navigation: Overview, My Apps, Account, Security Activity, Developer Docs
- Create/edit/delete OAuth clients, one-time client secret display, secret rotation grace period
- Full developer documentation with copy-paste Node.js examples

## Quick start

Requirements: Node.js >= 22 (verified with v24), **no npm install needed**.

```bash
npm run seed          # prepare demo data (idempotent)
npm start             # authorization server at http://localhost:4000
# in another terminal:
npm run demo:rp       # example RP at http://localhost:4100
npm run demo:test-app # test app at http://localhost:4200
```

- Authorization server: <http://localhost:4000>
- Console: <http://localhost:4000/console>
- Developer docs: <http://localhost:4000/docs>

Demo account: `alice@aurora.dev` / `Aurora#2026`. Test app local accounts: `tester@test.local` / `Test#2026`.

## Tests

```bash
npm test        # 121+ tests (node:test, zero dependencies)
npm run test:rp # example RP tests
```

## Production deployment

See [deploy/README.md](deploy/README.md) for the Caddy + systemd + DNS setup and the `bind-domain.sh` script. Current public demo: <https://sso.tokenr.xyz>.

## License

This project is licensed under **CC BY-NC-SA 4.0** — free for non-commercial learning and sharing, with attribution and share-alike. Commercial use requires the author's written permission. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The slider captcha UI is inspired by and adapted from [AJ-Captcha](https://github.com/anji-plus/captcha) (Apache-2.0, Copyright © 2018 anji-plus), rewritten in vanilla JS/CSS for Aurora ID; see [third_party/AJ-Captcha/NOTICE.md](third_party/AJ-Captcha/NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Captcha verifiers & usage

Each account can create up to five captcha verifiers (one per OAuth client) at `/captcha/verifiers`, with custom image URLs, IP allow/deny lists, tolerance, difficulty and TTL. Every challenge issue, pass, fail and IP-whitelist bypass is recorded (30-day retention); the verifier list shows aggregate stats and each verifier has a usage page (`/captcha/verifiers/<id>/usage`) with a 7-day trend chart and recent records.
