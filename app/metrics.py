from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import models

# --- HTTP-метрики (заполняются middleware) ---
HTTP_REQUESTS = Counter(
    "http_requests_total", "Число HTTP-запросов", ["method", "path", "status"]
)
HTTP_LATENCY = Histogram(
    "http_request_duration_seconds", "Время обработки HTTP-запроса, с", ["method", "path"]
)

# --- Прикладные счётчики (растут при работе API) ---
SCANS_EXECUTED = Counter("sast_scans_executed_total", "Число выполненных сканирований")
FINDINGS_DETECTED = Counter(
    "sast_findings_detected_total", "Число найденных уязвимостей", ["severity"]
)
RULES_REJECTED = Counter(
    "sast_rules_rejected_total", "Число правил, отклонённых из-за некорректного регулярного выражения"
)

# --- Gauge-метрики (читаются из БД в момент запроса /metrics) ---
PROJECTS_GAUGE = Gauge("sast_projects_total", "Число проектов в БД")
RULES_GAUGE = Gauge("sast_rules_total", "Число правил в БД")
SCANS_GAUGE = Gauge("sast_scans_total", "Число сканирований в БД")
FINDINGS_GAUGE = Gauge("sast_findings_total", "Число находок в БД")


def render_metrics(db: Session):
    """Обновляет Gauge из БД и возвращает текст в формате Prometheus."""
    try:
        PROJECTS_GAUGE.set(db.query(func.count(models.Project.id)).scalar() or 0)
        RULES_GAUGE.set(db.query(func.count(models.Rule.id)).scalar() or 0)
        SCANS_GAUGE.set(db.query(func.count(models.Scan.id)).scalar() or 0)
        FINDINGS_GAUGE.set(db.query(func.count(models.Finding.id)).scalar() or 0)
    except Exception:
        # БД недоступна: HTTP-метрики всё равно отдаём
        pass
    return generate_latest(), CONTENT_TYPE_LATEST
