# Отчёт о реализации

Актуально на 2026-08-15. Production API: `1.3.0`. Интерфейс: `1.4`. Alembic head: `20260815_18`.

## Реализованные подсистемы

- Нормализованный asset inventory: identities, observations, interfaces, addresses, services, software, certificates, relationships, tags, sites, zones, groups, saved queries, merge/split/archive.
- Scan orchestration: policies, Nmap, Naabu, httpx, Nuclei, Greenbone GMP, ZAP, Syft/Grype и Trivy; coverage, artifacts, cancellation, atomic job claim и recovery недоставленных заданий.
- Finding pipeline: canonical deduplication, multi-source evidence, confidence, vulnerability definitions, CVSS/EPSS/KEV/BDU enrichment, priority, history, fixed/resurfaced lifecycle и targeted revalidation.
- Remediation: проекты, владельцы, SLA, прогресс, комментарии, risk-exception approval и автоматическое истечение принятого риска.
- Безопасность: HTTPS, server-side sessions, CSRF, RBAC, MFA TOTP, scoped API tokens, login throttling, encrypted credentials, SSH host-key pinning, external-scope enforcement и hash-chain audit.
- Operations: health checks, schedules, collectors, backups, HTML/CSV reports, Webhook/SMTP/Telegram notifications с deduplication и retry.
- UI: единая строгая операторская дизайн-система, сгруппированная навигация, dashboard, topology, assets, findings, scans, remediation, intelligence, notifications, governance и administration.

## Миграции

Линейная история Alembic `20260813_00` → `20260815_18`. Миграции 14–17 добавили vulnerability definitions, risk approvals, collectors, asset governance и certificate inventory. Миграция 18 добавила надёжное состояние доставки scan jobs без повторного запуска неизвестных legacy jobs. Destructive migrations не применялись.

## Проверки

- backend: 56 pytest-тестов, включая parser fixtures Nmap, Greenbone, Nuclei, ZAP, Trivy, Grype, Naabu и httpx;
- frontend: production Next.js build и TypeScript проходят;
- production browser QA: 18 маршрутов на 1910, 1366 и 1024 px, без зависания сессии, глобального overflow и ошибок console;
- production: PostgreSQL/Redis/backend/frontend/worker/scheduler/nginx работают; Greenbone и ZAP доступны; `/api/health` возвращает `ok`;
- backup: полный restore drill выполнен в изолированной временной БД;
- Telegram Bot API доступен контейнерам через ограниченный системный Mihomo bridge.

## Известные ограничения

- PDF исключён из объёма по решению владельца; доступны HTML и CSV.
- Для публичного production нужны доверенные DNS/TLS, off-host encrypted backups, ротация секретов и нагрузочные испытания под целевой объём.
- Часть старых frontend API-моделей всё ещё использует `any`; это технический долг типизации, а не отсутствие runtime-функции.
- XENO честно позиционируется как ASM/VM, Asset Inventory, Exposure Monitoring и Basic Security Event Monitoring, а не EDR, SIEM, антивирус, IPS или SOAR.
