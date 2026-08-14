# Аудит продукта

Актуально на 2026-08-15. Реализованы нормализованный asset inventory и topology, attack-surface changes, canonical findings/sources/history, evidence/confidence, risk priority, CVSS/EPSS/KEV/BDU, lifecycle и risk acceptance, SLA/comments, remediation projects, доказательная revalidation, multi-engine policies/coverage/artifacts/cancel, Greenbone GMP, RBAC/MFA/sessions/CSRF/API tokens/audit chain, external scope, encrypted credentials, уведомления, onboarding, HTTPS и detailed health.

Схема расширяется только линейными Alembic revisions; legacy поля сохранены. Production PostgreSQL volume и накопленные assets/findings/scans не пересоздаются.

Оставшийся продуктовый долг: отдельный нормализованный каталог Vulnerability Definition поверх CVE cache; approval workflow для исключений риска; optional Collector transport; более широкий fixture-based integration suite для каждого scanner format; полная типизация legacy frontend API вместо `any`; timezone-aware datetime и Pydantic v3 migration. PDF исключён из текущего объёма по прямому решению владельца; HTML/CSV отчёты сохранены.

Позиционирование: ASM, VM, Asset Inventory, Exposure Monitoring и Basic Security Event Monitoring. XENO не заявляется как EDR/SIEM/антивирус/IPS/SOAR и не имеет регуляторной сертификации.
