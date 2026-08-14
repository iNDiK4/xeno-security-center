# Модель безопасности

- Production UI доступен только по HTTPS; HTTP перенаправляется 308, включены HSTS, CSP, frame/content/referrer/permissions headers.
- Вход использует server-side сессии: cookie `HttpOnly`, `Secure`, `SameSite=Strict`; unsafe-запросы требуют CSRF token. Logout отзывает сессию в БД.
- Роли: viewer только читает; operator меняет рабочие сущности и запускает разрешённые сканы; admin управляет пользователями, credentials, scope, токенами и уведомлениями.
- MFA TOTP доступна пользователю; seed хранится зашифрованным. API tokens хранят только hash и имеют scopes/expiry/revocation.
- Login throttling учитывает identity и IP. Audit log содержит identity и hash chain; целостность проверяется API.
- Внутренние цели ограничены `ALLOWED_CIDRS`; внешний target требует подтверждённого scope и включённого external scanning. Webhook защищён от private/loopback/link-local адресов, redirect отключён, TLS проверяется, payload подписывается HMAC.
- SSH credential test требует предварительно подтверждённый host key.

Секреты `.env`, backup и TLS private key должны иметь минимальные права и храниться вне Git. API docs закрыты Nginx. Сканируйте только принадлежащие вам системы или системы с явным разрешением.
