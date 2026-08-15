"""Parser for operator-supplied official BDU FSTEC CSV/XLSX exports."""
import csv
import io
import re
from datetime import datetime, timezone
from openpyxl import load_workbook

ALIASES = {
    "bdu": ("идентификатор бду", "идентификатор", "bdu id", "bdu"),
    "cve": ("идентификаторы других систем описаний уязвимости", "cve", "идентификатор cve"),
    "description": ("описание уязвимости", "описание", "наименование уязвимости"),
    "remediation": ("способ устранения", "рекомендации по устранению", "меры по устранению"),
}

def _normalize(value) -> str:
    return " ".join(str(value or "").strip().lower().split())

def _rows_from_csv(data: bytes):
    text = None
    for encoding in ("utf-8-sig", "cp1251"):
        try: text = data.decode(encoding); break
        except UnicodeDecodeError: pass
    if text is None: raise ValueError("Файл должен быть UTF-8 или Windows-1251")
    dialect = csv.Sniffer().sniff(text[:4096], delimiters=";,\t")
    return list(csv.DictReader(io.StringIO(text), dialect=dialect))

def _rows_from_xlsx(data: bytes):
    sheet = load_workbook(io.BytesIO(data), read_only=True, data_only=True).active
    values = sheet.iter_rows(values_only=True); headers = [str(v or "") for v in next(values)]
    return [dict(zip(headers, row)) for row in values]

def parse_bdu_export(data: bytes, filename: str) -> list[dict]:
    rows = _rows_from_xlsx(data) if filename.lower().endswith(".xlsx") else _rows_from_csv(data)
    result = []
    for row in rows:
        normalized = {_normalize(k): str(v or "").strip() for k, v in row.items()}
        def pick(name): return next((normalized[a] for a in ALIASES[name] if a in normalized), "")
        bdu_raw, cve_raw = pick("bdu"), pick("cve")
        bdu = next(iter(re.findall(r"BDU[:\-]\d{4}[-:]\d+", bdu_raw, re.I)), "").upper().replace("BDU-", "BDU:")
        cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", cve_raw, re.I)))
        if bdu and cves:
            fetched_at = datetime.now(timezone.utc).replace(tzinfo=None)
            for cve in cves: result.append({"bdu_id": bdu, "cve_id": cve.upper(), "description": pick("description"), "remediation": pick("remediation"), "fetched_at": fetched_at})
    return result
