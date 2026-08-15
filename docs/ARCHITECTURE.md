# Архитектура

Frontend — Next.js 16/React 19/TypeScript/Tailwind/TanStack Query. Backend — FastAPI, SQLAlchemy 2 async, Alembic и PostgreSQL 16. Redis/Dramatiq доставляет задания одному host-network scanner worker; scheduler создаёт задания, обрабатывает очередь уведомлений и сроки исключений риска. Nginx завершает TLS и проксирует frontend/API.

Для изолированных сегментов предусмотрен исходящий HTTPS Collector transport: одноразовая регистрация, digest долгоживущего токена, heartbeat, отзыв и ограниченный приём нормализованных активов/сервисов/находок. Коллектор не предоставляет центральному серверу произвольное удалённое выполнение; принятые данные проходят общий asset resolver, enrichment, risk, canonical ingestion и audit pipeline.

Ядро данных — `Asset` с identities, observations, interfaces, addresses, services, software, relationships, Site/Zone и бизнес-контекстом. `Finding` является экземпляром риска на активе; `FindingSource` хранит независимые доказательства движков, canonical key обеспечивает корреляцию, history — жизненный цикл. ScanJob связан с policy, engine runs, coverage и immutable metadata артефактов.

Поток данных: scanner adapter → нормализация → asset resolver → canonical finding ingestion → intelligence enrichment → priority/risk → lifecycle/remediation → уведомления. Ошибка вторичного движка даёт degraded result и не уничтожает результаты остальных.

Greenbone работает отдельным официальным стеком и подключается через GMP Unix socket. Секреты credentials и каналов уведомлений шифруются Fernet; API никогда не возвращает plaintext.
