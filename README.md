# XENO Security Center

Self-hosted платформа Attack Surface Management и Vulnerability Management для собственной локальной инфраструктуры и подтверждённого внешнего контура.

XENO объединяет inventory активов, изменения поверхности атаки, Nmap/Naabu/httpx/Nuclei/Greenbone/ZAP/Syft/Grype/Trivy, нормализацию находок, CVSS/EPSS/KEV/BDU, remediation, SLA, повторную проверку, уведомления и аудит действий. Это не EDR, SIEM, антивирус, IPS или средство автоматической эксплуатации.

## Быстрый запуск

1. Скопируйте `.env.example` в `.env` и замените все секреты.
2. Выпустите TLS-сертификат и положите ключи в `certs/` согласно `nginx.conf`.
3. Запустите `docker compose config`, затем `docker compose up -d --build`.
4. Откройте HTTPS-адрес. На чистой БД появится мастер первичной настройки.

Подробности: [архитектура](docs/ARCHITECTURE.md), [развёртывание](docs/DEPLOYMENT.md), [безопасность](docs/SECURITY.md), [сканеры](docs/SCANNERS.md), [коллекторы](docs/COLLECTORS.md), [backup/restore](docs/BACKUP_RESTORE.md), [отчёт о реализации](docs/IMPLEMENTATION_REPORT.md).
