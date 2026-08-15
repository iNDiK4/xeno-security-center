# Security Policy

## Reporting a vulnerability

Не публикуйте сведения об уязвимости XENO в открытом issue до исправления. Используйте GitHub Private Vulnerability Reporting в разделе **Security → Advisories → Report a vulnerability** репозитория либо закрытый канал владельца развёртывания.

В сообщении укажите затронутую версию/commit, сценарий воспроизведения, ожидаемое влияние и безопасный proof of concept без чужих данных. Не проводите destructive testing и не сканируйте чужую инфраструктуру.

## Scope

Принимаются сообщения об authentication/RBAC bypass, утечке secrets, нарушении scanner scope, SSRF, command injection, unsafe file handling, audit integrity и supply-chain рисках. Конфигурационные проблемы конкретной установки рассматриваются отдельно от дефектов продукта.

Подробная модель защиты: [docs/SECURITY.md](docs/SECURITY.md).
