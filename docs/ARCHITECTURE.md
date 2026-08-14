# Архитектура

Frontend — Next.js 16/React 18/TypeScript/Tailwind/TanStack Query. Backend — FastAPI, SQLAlchemy 2 async, Alembic и PostgreSQL 16. Redis/Dramatiq доставляет задания одному host-network scanner worker; scheduler создаёт задания и обрабатывает очередь уведомлений. Nginx завершает TLS и проксирует frontend/API.

Ядро данных — `Asset` с identities, observations, interfaces, addresses, services, software, relationships, Site/Zone и бизнес-контекстом. `Finding` является экземпляром риска на активе; `FindingSource` хранит независимые доказательства движков, canonical key обеспечивает корреляцию, history — жизненный цикл. ScanJob связан с policy, engine runs, coverage и immutable metadata артефактов.

Поток данных: scanner adapter → нормализация → asset resolver → canonical finding ingestion → intelligence enrichment → priority/risk → lifecycle/remediation → уведомления. Ошибка вторичного движка даёт degraded result и не уничтожает результаты остальных.

Greenbone работает отдельным официальным стеком и подключается через GMP Unix socket. Секреты credentials и каналов уведомлений шифруются Fernet; API никогда не возвращает plaintext.
