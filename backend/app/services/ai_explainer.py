import json
import logging

import httpx
from app.models.finding import Finding

logger = logging.getLogger(__name__)

PROMPT_TEMPLATE = """
Ты — эксперт по кибербезопасности в компании XENO Security. Объясни следующую находку для системного администратора.

## Данные находки
- **ID**: {finding_id}
- **Название**: {title}
- **Описание**: {description}
- **Критичность**: {severity}
- **CVSS**: {cvss_score} ({cvss_vector})
- **EPSS**: {epss_score}
- **CISA KEV**: {kev_active}
- **CVE**: {cve_ids}
- **CPE**: {cpe}
- **Сканер**: {scanner_engine}
- **Доказательство**: {evidence}

## Формат ответа
Ответь на русском языке в следующем формате:

### 🎯 Почему это проблема?
(Объяснение в чём заключается уязвимость и её потенциальное воздействие)

### ⚠️ Насколько это опасно?
(Оценка реального риска для данной инфраструктуры)

### 🔍 Что проверить?
(Конкретные шаги для проверки, затронут ли действительно эта система)

### 🛠 Как исправить?
(Пошаговая инструкция по устранению уязвимости)

### 💥 Что может сломаться?
(Потенциальные побочные эффекты от исправления)

### ✅ Как верифицировать исправление?
(Способы убедиться, что уязвимость устранена)
"""


async def explain_finding(finding: Finding, config) -> str:
    """Generate AI explanation for a finding via OpenAI-compatible API."""
    evidence_str = finding.evidence or "Нет данных"
    if isinstance(evidence_str, dict):
        evidence_str = json.dumps(evidence_str, ensure_ascii=False)[:3000]
    cve_str = ", ".join(finding.cve_ids) if finding.cve_ids else "Нет"
    kev_str = "Да — активно эксплуатируется" if finding.kev_active else "Нет"

    prompt = PROMPT_TEMPLATE.format(
        finding_id=str(finding.id)[:8],
        title=finding.title,
        description=finding.description[:2000],
        severity=finding.severity.value,
        cvss_score=finding.cvss_score or "N/A",
        cvss_vector=finding.cvss_vector or "N/A",
        epss_score=finding.epss_score or "N/A",
        kev_active=kev_str,
        cve_ids=cve_str,
        cpe=finding.cpe or "N/A",
        scanner_engine=finding.scanner_engine,
        evidence=evidence_str[:3000],
    )

    try:
        async with httpx.AsyncClient(timeout=60) as client:
            resp = await client.post(
                f"{config.AI_API_BASE_URL}/chat/completions",
                headers={
                    "Authorization": f"Bearer {config.AI_API_KEY}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": config.AI_MODEL,
                    "messages": [
                        {"role": "system", "content": "Ты — эксперт по кибербезопасности XENO Security. Отвечай на русском."},
                        {"role": "user", "content": prompt},
                    ],
                    "temperature": 0.3,
                    "max_tokens": 2000,
                },
            )
            resp.raise_for_status()
            data = resp.json()
            return data["choices"][0]["message"]["content"]
    except httpx.TimeoutException:
        return "⏱ Таймаут при обращении к AI. Попробуйте позже."
    except httpx.HTTPStatusError as e:
        return f"❌ Ошибка AI API: {e.response.status_code}. Проверьте настройки AI в разделе Настройки."
    except Exception as e:
        logger.error(f"AI explain error: {e}")
        return f"❌ Ошибка при генерации объяснения: {e}"
