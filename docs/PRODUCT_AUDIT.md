# Аудит продукта

Актуально на 2026-08-15. Аудит опирается на исходники, линейную историю Alembic, 56 автоматических тестов, production build, runtime health и браузерный проход всех основных маршрутов.

## Доказанно реализовано

| Область | Состояние и доказательство |
|---|---|
| Asset Inventory | Нормализованные модели identity/observation/interface/address/service/software/certificate и governance API; parser и governance tests. |
| Findings | Canonical key, несколько sources, evidence/confidence, vulnerability definitions, history, fixed/resurfaced и revalidation tests. |
| Risk | Раздельные severity, confidence, EPSS/KEV/exposure/business context и итоговый priority; risk approvals с expiry. |
| Remediation | Projects, owner, due date, SLA, progress и finding assignment; production UI показывает реальную очередь. |
| Scanning | Multi-engine policies, coverage, artifacts, cancellation, Greenbone GMP и atomic dispatch/recovery; fixtures восьми форматов. |
| Authentication | Server sessions, Secure/HttpOnly/SameSite cookie, CSRF, RBAC, TOTP MFA, scoped token hashes и login throttling. |
| Scope и secrets | CIDR policy, confirmed external scope, encrypted credentials, SSH host-key pinning, SSRF-safe webhook и encrypted notification secrets. |
| Audit и operations | Hash-chain audit integrity, correlation IDs, structured logs, health checks, backup freshness и restore drill. |
| UI | Единая операторская система; 18 production routes проверены на 1910/1366/1024 px, console errors отсутствуют. |

## Не маскируемый инженерный долг

- Доверенный публичный сертификат и DNS зависят от среды развёртывания; локальный экземпляр использует private CA/self-signed TLS.
- Off-host encrypted backup и централизованная ротация секретов требуют внешнего хранилища/политики владельца.
- Нагрузочные и SLA-тесты нужно калибровать под фактический размер сети и частоту сканирований.
- Полная строгая типизация legacy frontend API остаётся отдельной задачей.
- PDF намеренно не реализуется; HTML/CSV сохраняются.

## Позиционирование

XENO Security Center — self-hosted ASM/VM, Asset Inventory, Exposure Monitoring и Basic Security Event Monitoring. Продукт не заявляет функции EDR, SIEM, антивируса, IPS, SOAR, автоматической эксплуатации или регуляторную сертификацию.
