# Production-развёртывание

Требуются Linux, Docker Engine с Compose v2, статический LAN IP, DNS/сертификат и отдельные секреты PostgreSQL, Fernet, ZAP и bootstrap admin. Выполните:

```bash
cp .env.example .env
# Сгенерируйте все значения replace-with-*; POSTGRES_PASSWORD в
# DATABASE_URL должен совпадать с отдельной переменной POSTGRES_PASSWORD.
chmod 600 .env certs/xeno.key
docker compose config
docker compose build
docker compose up -d
docker compose exec backend alembic current
```

Fernet-ключ можно создать командой `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`, а остальные секреты — `openssl rand -base64 48`. После первичной настройки удалите bootstrap-пароль из `.env` и пересоздайте backend.

Если Telegram недоступен напрямую, задайте `TELEGRAM_PROXY_URL` как доверенный HTTP proxy, доступный из контейнера. Не публикуйте proxy наружу и не помещайте Bot Token в `.env`: он вводится в UI и хранится зашифрованно.

Не публикуйте PostgreSQL, Redis или ZAP во внешнюю сеть; compose привязывает их к loopback. Scanner worker сохраняет host network и `NET_RAW/NET_ADMIN`, необходимые для сетевого обнаружения. Greenbone socket монтируется read/write только сервисам, которым нужен GMP.

После запуска проверьте HTTPS redirect, certificate chain, `/api/health`, авторизацию, `/api/system/health`, engine catalog, audit integrity и backup freshness. Обновление выполняйте только после дампа: распакуйте новый код, `docker compose build`, `docker compose up -d`; backend применит последовательный Alembic head.
