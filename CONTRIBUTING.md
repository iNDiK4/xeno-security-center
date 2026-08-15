# Участие в разработке

1. Создайте отдельную ветку и не добавляйте `.env`, ключи, сертификаты, дампы, scan artifacts или данные реальной инфраструктуры.
2. Изменения БД оформляйте только линейной Alembic migration без удаления production-данных.
3. Сохраняйте enforcement разрешённого scope и не добавляйте автоматическую эксплуатацию целей.
4. Для scanner parser добавляйте обезличенный fixture и тест нормализации.
5. Перед pull request выполните backend tests, frontend production build и `docker compose config --quiet`.

```bash
PYTHONPATH=backend pytest -q backend/tests
cd frontend && npm ci && npm run build
docker compose config --quiet
```

Pull request должен описывать изменение схемы/API, security impact, способ проверки и совместимость с существующими данными.
