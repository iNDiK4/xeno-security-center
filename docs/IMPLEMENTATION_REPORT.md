# Отчёт о реализации

## Реализовано

Миграции до `20260815_13` добавили безопасность пользователей, audit chain, intelligence, нормализованный inventory, scan policies/coverage/artifacts, notifications, onboarding и remediation projects. Greenbone, Naabu, httpx, Nuclei, ZAP, Syft/Grype и Trivy оркестрированы единым worker pipeline. Finding ingestion выполняет cross-engine dedup, evidence history, resurfacing и risk enrichment. Добавлены HTTPS, CSRF, MFA, RBAC, scoped tokens, login throttling, credentials host-key pinning, notifications с retry/dedup и SSRF protection.

Frontend содержит inventory/topology/exposure changes, scan execution coverage, finding workspace/detail, remediation projects и SLA, intelligence, notifications, settings, schedules, monitoring и onboarding. Production Next.js build проходит.

## Проверки

- `python -m compileall backend/app`;
- production Next.js build/typecheck;
- pytest в production backend container;
- последовательный Alembic head и дамп перед каждым deploy;
- HTTPS/API login, CSRF/RBAC endpoints, setup replay 409, webhook SSRF block;
- container health и runtime logs.

## Известные ограничения

См. `PRODUCT_AUDIT.md`. Отчёты PDF не входят в текущий объём по решению владельца. Для полной коммерческой эксплуатации дополнительно нужны регулярные restore drills, внешний TLS/DNS, ротация секретов, off-host encrypted backup и нагрузочные тесты на объёме конкретного заказчика.
