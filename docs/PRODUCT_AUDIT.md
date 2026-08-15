# Аудит продукта

Актуально на 2026-08-15. XENO реализует нормализованный asset inventory и topology, attack-surface changes, canonical findings/sources/history, evidence/confidence, risk priority, CVSS/EPSS/KEV/BDU, lifecycle, SLA/comments, remediation projects, доказательную revalidation, multi-engine policies/coverage/artifacts/cancel, Greenbone GMP, RBAC/MFA/sessions/CSRF/API tokens/audit chain, external scope, encrypted credentials, уведомления, onboarding, HTTPS и детальный operational health.

Миграции `20260815_14` и `20260815_15` добавили нормализованный каталог Vulnerability Definition, связи находок с определениями, управляемое согласование исключений риска с истечением срока и безопасный optional Collector transport. Контрактные fixtures покрывают Nmap XML, Greenbone XML, Nuclei JSONL, ZAP JSON, Trivy JSON, Grype JSON, Naabu JSONL и httpx JSONL. Схема расширяется линейными Alembic revisions; legacy-поля и production-данные не пересоздаются.

Оставшийся инженерный долг, не маскируемый как готовая функция: полная типизация старых frontend API-моделей; переход существующей схемы дат на timezone-aware значения; off-host зашифрованные резервные копии; автоматическая ротация production-секретов и TLS-сертификатов; нагрузочные/SLA-тесты на объёме конкретного заказчика. Локальный restore drill выполнен успешно. PDF исключён из объёма по решению владельца; HTML/CSV отчёты сохранены.

Позиционирование: self-hosted ASM, VM, Asset Inventory, Exposure Monitoring и Basic Security Event Monitoring. XENO не заявляется как EDR, SIEM, антивирус, IPS или SOAR и не имеет регуляторной сертификации.
