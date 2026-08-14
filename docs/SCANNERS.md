# Движки сканирования

- Nmap: discovery, fingerprint, TCP/UDP и NSE.
- Naabu: быстрый TCP discovery.
- httpx: HTTP fingerprint и технологии.
- Nuclei: template-based проверки с ограничениями runtime policy.
- Greenbone/OpenVAS: полноценный vulnerability assessment, progress/cancel/report/QoD/solution/evidence через GMP.
- ZAP: активная web-проверка только для явного web policy.
- Syft + Grype и Trivy: SBOM/уязвимости явной image/path цели; не применяются автоматически к произвольному IP.

Built-in policies задают применимые движки и timeout. Для каждого запуска сохраняются engine runs, coverage, limitations и hash артефакта. `skipped` означает неприменимость или отсутствие обязательной цели и не маскируется под успех. Обновляйте базы Nuclei/Greenbone/Grype/Trivy контролируемо и фиксируйте версии образов.

Парсеры закреплены fixture-contract тестами для Nmap XML, Nuclei JSONL, ZAP JSON, Trivy JSON, Grype JSON, Naabu JSONL, httpx JSONL и Greenbone XML. Фикстуры находятся в `backend/tests/fixtures`; обновление формата сканера не допускается без прохождения этих контрактов.
