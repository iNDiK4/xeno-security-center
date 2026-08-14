# XENO Security Center — аудит продукта

Дата аудита: 2026-08-14. Аудит выполнен по фактическому коду, без предположения о наличии функций по одному лишь CLI в Docker-образе.

## Реализовано

- Next.js/React SOC-интерфейс: dashboard, активы, сеть, сканы, находки, мониторинг, внешний контур, доступы, расписания, отчёты, инструменты и настройки.
- FastAPI API, PostgreSQL, Redis/Dramatiq worker, scheduler, Nginx, ежедневный backup.
- Nmap discovery/fingerprint/full TCP и UDP, NSE; Nuclei automatic scan.
- Активы, сетевые сервисы, CVE enrichment, базовый risk score, finding lifecycle, расписания.
- Шифрованные SSH/WinRM/SNMP credentials; SSH host key pinning.
- Разрешённые external scopes, syslog brute-force detector, audit middleware.
- CSV и HTML executive report, AI-объяснение через OpenAI-compatible API.
- Отдельный Greenbone Community stack установлен на production host; интеграции через XENO API ещё нет.

## Существующие модели и API

Модели до product-core migration: Asset, NetworkService, ScanJob, Finding, CVEDetail, ScanSchedule, Credential, SecurityEvent, ExternalScope, AuditLog. API: `/api/{assets,scans,findings,dashboard,posture,reports,tools,system,schedules,credentials,security-events,external-scopes,ai}`.

Migration `20260814_04` добавляет без удаления legacy-данных: AssetIdentity, AssetObservation, ScanEngineRun, FindingSource, FindingHistory; business context активов; progress/degraded state; canonical finding key, verification, priority и контролируемое принятие риска.

## Частично реализовано

- Asset inventory: ранее IP был уникальной идентичностью; новый resolver добавляет MAC/hostname/IP evidence, но интерфейсы, software inventory и ручной merge/split ещё нужны.
- Finding lifecycle существовал, но не сохранял полную историю и cross-engine sources. Product-core добавляет эти сущности.
- Trivy, httpx, Naabu, Syft и Grype установлены, но не все включены в pipeline.
- ZAP adapter зарегистрирован, но Compose не содержит гарантированно доступного ZAP daemon.
- CVE cache хранит CVSS/EPSS/KEV, однако production-grade refresh jobs и BDU connector отсутствуют.
- AuditLog существует, но полноценные identity-aware RBAC/session события отсутствуют.

## Изменения схемы

Использовать только последовательные Alembic revisions. Не удалять `assets.ip_address`, `findings.scanner_engine`, `findings.fingerprint` и другие legacy columns до завершения backfill и перевода всех API. Текущий head до изменений: `20260814_03`; новый head: `20260814_04`.

## Нельзя ломать

- Существующие URL и response fields frontend.
- PostgreSQL volume и накопленные assets/findings/scans.
- Host-network scanner worker и его NET_RAW/NET_ADMIN.
- External-scope enforcement и SSH host-key verification.
- Последовательный Alembic history.

## Обнаруженные дефекты и долг

- Basic Authentication передаётся по HTTP; нужен HTTPS, secure sessions и отказ от Nginx Basic Auth.
- `Base.metadata.create_all()` в lifespan обходит дисциплину миграций.
- Finding fingerprint включал scanner engine и мешал cross-engine correlation.
- Ошибка secondary engine делала весь scan failed; необходим degraded result по каждому engine.
- В некоторых Python-строках сохранён mojibake.
- `/api/findings/stats/summary` передаёт raw SQL без `text()` для SQLAlchemy 2.
- Нет RBAC/MFA/session invalidation, remediation projects, SLA/exceptions, PDF generator и полного integration-test набора.
- Greenbone report не импортируется в канонические findings.

## Адаптация задания

Проект расширяется поверх текущих моделей. Первая итерация создаёт нормализованный слой рядом с legacy columns и выполняет безопасный backfill IP identities. Scanner adapters переводятся на единый ingestion постепенно; старые endpoints сохраняются. Greenbone остаётся отдельным официальным stack и подключается через GMP, а не дублируется внутри backend container.
