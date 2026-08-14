# Production-развёртывание

Требуются Linux, Docker Engine с Compose v2, статический LAN IP, DNS/сертификат и отдельные секреты PostgreSQL, Fernet, ZAP и bootstrap admin. Выполните:

```bash
cp .env.example .env
chmod 600 .env certs/xeno.key
docker compose config
docker compose build
docker compose up -d
docker compose exec backend alembic current
```

Не публикуйте PostgreSQL, Redis или ZAP во внешнюю сеть; compose привязывает их к loopback. Scanner worker сохраняет host network и `NET_RAW/NET_ADMIN`, необходимые для сетевого обнаружения. Greenbone socket монтируется read/write только сервисам, которым нужен GMP.

После запуска проверьте HTTPS redirect, certificate chain, `/api/health`, авторизацию, `/api/system/health`, engine catalog, audit integrity и backup freshness. Обновление выполняйте только после дампа: распакуйте новый код, `docker compose build`, `docker compose up -d`; backend применит последовательный Alembic head.
