# Отчёт о реализации

## Реализовано

Линейные миграции до `20260815_16` добавили безопасность пользователей, audit chain, intelligence, нормализованный inventory, scan policies/coverage/artifacts, notifications, onboarding, remediation projects, vulnerability definitions, risk-exception approvals, collectors и asset governance. Asset governance включает теги, static/dynamic groups, saved queries, merge suggestions, ручной merge/split и архивирование без физического удаления истории. Greenbone, Naabu, httpx, Nuclei, ZAP, Syft/Grype и Trivy оркестрированы единым worker pipeline. Finding ingestion выполняет cross-engine dedup, evidence history, resurfacing, связь с определениями уязвимостей и risk enrichment.

Контур безопасности включает HTTPS, CSRF, MFA, RBAC, scoped API tokens, login throttling, одноразовые enrollment tokens, хранение только digest долгоживущих collector-токенов, credential encryption, SSH host-key pinning, webhook SSRF protection и hash-chain audit. Collector принимает только ограниченные нормализованные наблюдения в разрешённых CIDR и не предоставляет удалённую командную оболочку.

Frontend содержит inventory/topology/exposure changes, asset-governance workspace, scan execution coverage, finding workspace/detail, remediation/SLA, intelligence, notifications, settings, schedules, monitoring, onboarding, collectors и risk approvals. Версия интерфейса согласована с API `1.3.0`.

## Проверки

- production Next.js build и TypeScript проходят;
- backend compile/import и pytest: 43 теста проходят;
- scanner contract fixtures покрывают восемь форматов;
- Alembic имеет один head `20260815_16`; миграция 16 проверена на свежем клоне production БД до применения;
- перед deploy создаются PostgreSQL dumps;
- полный backup `/opt/xeno-security/backups/manual/xeno-20260814T234035Z.tar` проверен по SHA и успешно восстановлен в изолированную временную БД;
- production health проверяет PostgreSQL, Redis/queue, scan pipeline, Greenbone socket, artifacts и свежесть backup;
- HTTPS/API login, CSRF/RBAC, setup replay, risk-acceptance guard, collector bearer auth и webhook SSRF block проверены.

## Эксплуатационные ограничения

PDF не входит в объём по решению владельца. Для коммерческой эксплуатации вне локального контура нужны внешний доверенный TLS/DNS, off-host encrypted backup, регламент ротации секретов и нагрузочные тесты на целевом объёме. Подробный честный срез приведён в `PRODUCT_AUDIT.md`.
