# XENO Security Center

[![Quality](https://github.com/iNDiK4/xeno-security-center/actions/workflows/quality.yml/badge.svg)](https://github.com/iNDiK4/xeno-security-center/actions/workflows/quality.yml)
[![Website](https://img.shields.io/badge/website-xeno--protect.cc-13b8a6)](https://xeno-protect.cc/)
[![Self-hosted](https://img.shields.io/badge/deployment-self--hosted-334155)](#быстрый-запуск)

Self-hosted платформа Attack Surface Management и Vulnerability Management для инвентаризации инфраструктуры, контроля экспозиции и полного цикла устранения уязвимостей.

**XENO Security Center** is a self-hosted ASM/VM platform for asset discovery, attack-surface monitoring, vulnerability prioritization and remediation operations.

XENO объединяет обнаружение активов, историю изменений, Nmap/Naabu/httpx/Nuclei/Greenbone/ZAP/Syft/Grype/Trivy, нормализацию доказательств, CVSS/EPSS/KEV/БДУ, приоритизацию, SLA, remediation-проекты, повторную проверку и уведомления. Это не EDR, SIEM, антивирус, IPS или средство автоматической эксплуатации.

## Возможности

- единый inventory: идентичности, интерфейсы, адреса, сервисы, ПО, сертификаты, связи, теги, площадки и зоны;
- активное и пассивное обнаружение с дедупликацией активов;
- управляемые scan policies, coverage, artifacts, cancellation и восстановление потерянных заданий;
- canonical findings с несколькими источниками, evidence, confidence и lifecycle `new → active → fixed → resurfaced`;
- Risk Priority на основе severity, EPSS, KEV, экспозиции, критичности актива и достоверности;
- remediation-проекты, владельцы, сроки SLA, исключения риска и revalidation;
- защищённые Webhook, SMTP и Telegram-уведомления с повторными попытками;
- HTTPS, server-side sessions, CSRF, RBAC, TOTP MFA, scoped API tokens и hash-chain audit log;
- разрешённый внешний контур и безопасные SSH credentials с host-key pinning;
- HTML/CSV-отчёты, системное здоровье, резервное копирование и optional collectors.

## Стек

Frontend: Next.js 16, React 19, TypeScript, Tailwind CSS, TanStack Query и Recharts. Backend: Python 3.12, FastAPI, SQLAlchemy 2 async, PostgreSQL 16, Redis 7, Dramatiq и Alembic. Развёртывание: Docker Compose и Nginx. Greenbone/OpenVAS подключается через GMP Unix socket.

## Быстрый запуск

Требуются Linux, Docker Engine и Docker Compose v2.

```bash
cp .env.example .env
# Сгенерируйте уникальные POSTGRES_PASSWORD, JWT_SECRET,
# CREDENTIAL_ENCRYPTION_KEY и BOOTSTRAP_ADMIN_PASSWORD.
mkdir -p certs backups
chmod 700 certs backups
docker compose config
docker compose up -d --build
docker compose exec backend alembic current
```

В production установите доверенный TLS-сертификат в `certs/`, ограничьте доступ сетевым экраном и откройте HTTPS-адрес XENO. На чистой базе мастер настройки создаёт первоначального администратора и разрешённые локальные сети.

## Проверка

```bash
docker build -t xeno-backend-test backend
docker run --rm xeno-backend-test sh -lc \
  'pip install -q pytest && PYTHONPATH=/app pytest -q'

docker build -t xeno-frontend-test frontend
docker compose config --quiet
```

## Документация

- [Архитектура](docs/ARCHITECTURE.md)
- [Развёртывание](docs/DEPLOYMENT.md)
- [Модель безопасности](docs/SECURITY.md)
- [Сканеры и нормализация](docs/SCANNERS.md)
- [Коллекторы](docs/COLLECTORS.md)
- [Backup и restore](docs/BACKUP_RESTORE.md)
- [Аудит продукта](docs/PRODUCT_AUDIT.md)
- [Отчёт о реализации](docs/IMPLEMENTATION_REPORT.md)

## Ответственное использование

Сканируйте только собственные системы или цели, на аудит которых у вас есть явное разрешение. Внешнее сканирование в XENO выключено по умолчанию и требует добавленного разрешённого scope.
