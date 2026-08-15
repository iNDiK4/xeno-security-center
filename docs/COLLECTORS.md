# Коллекторы удалённых площадок

Коллектор нужен для сегмента, к которому центральный scanner worker не имеет маршрута. Центральный сервер не открывает входящие порты на площадке: агент устанавливает исходящее HTTPS-соединение, проверяет сертификат XENO и отправляет ограниченный нормализованный пакет. Коллектор не получает команды произвольного shell-выполнения.

Администратор создаёт в интерфейсе «Коллекторы площадок» одноразовый токен со сроком 30 минут. На узле площадки:

```bash
sudo install -m 0755 ops/xeno_collector.py /usr/local/bin/xeno-collector
sudo xeno-collector --ca /etc/xeno/xeno-ca.crt enroll \
  --url https://xeno.example.internal --token 'ONE_TIME_TOKEN' \
  --version 1.0 --capability inventory --capability vulnerability-results
sudo xeno-collector heartbeat
sudo xeno-collector submit /var/lib/xeno-collector/result.json
```

Долгоживущий токен сохраняется атомарно с правами `0600`; сервер хранит только SHA-256 digest. Регистрационный токен одноразовый, имеет TTL и блокируется транзакционно. Отзыв коллектора немедленно делает его bearer token недействительным.

Формат отправки:

```json
{
  "assets": [{
    "ip": "192.168.10.20", "hostname": "srv-01", "mac": "00:11:22:33:44:55",
    "services": [{"port": 443, "protocol": "tcp", "service": "https", "product": "nginx", "version": "1.24"}]
  }],
  "findings": [{
    "target_ip": "192.168.10.20", "title": "Проверка конфигурации TLS", "description": "...",
    "severity": "high", "engine": "site-scanner", "confidence": 0.9,
    "cve_ids": [], "evidence": "...", "remediation": "..."
  }]
}
```

Ограничения одного пакета: 500 активов, 1000 сервисов на актив и 2000 находок. IP должен входить в `ALLOWED_CIDRS`; размеры строк и диапазоны портов валидируются. Приём создаёт завершённый scan job с provenance коллектора, использует общий asset resolver, CVE enrichment, risk engine, canonical dedup/history и каталог определений уязвимостей.
