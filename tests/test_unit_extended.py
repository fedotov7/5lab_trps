import pytest

from app.main import DEFAULT_RULES
from tests.conftest import metric_value

SAMPLE_CODE = (
    "import os\n"
    'password = "admin123"\n'
    "result = eval(user_input)\n"
    'cursor.execute("SELECT * FROM users WHERE id=" + uid)\n'
)


def _add_default_rules(client):
    for name, pattern, severity, cwe, description in DEFAULT_RULES:
        r = client.post("/rules/", json={"name": name, "pattern": pattern, "severity": severity,
                                         "cwe": cwe, "description": description})
        assert r.status_code == 201


def _new_project(client, name="demo"):
    r = client.post("/projects/", json={"name": name, "language": "python"})
    assert r.status_code == 201
    return r.json()["id"]


# ---------- Успешные сценарии (Т1, Т2, Т3) ----------
def test_health_reports_db_up(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "db": "up"}


def test_metrics_endpoint_returns_prometheus_format(client):
    r = client.get("/metrics")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert "# TYPE http_requests_total counter" in r.text
    assert "sast_projects_total" in r.text


def test_rule_created_and_listed(client):
    created = client.post("/rules/", json={"name": "my-rule", "pattern": r"todo", "severity": "low"})
    assert created.status_code == 201
    names = [rule["name"] for rule in client.get("/rules/").json()]
    assert "my-rule" in names


def test_scan_detects_three_vulnerabilities(client):
    _add_default_rules(client)
    pid = _new_project(client)
    r = client.post(f"/projects/{pid}/scans", json={"code": SAMPLE_CODE})
    assert r.status_code == 201
    found = {(f["line"], f["rule_name"], f["severity"]) for f in r.json()["findings"]}
    assert found == {
        (2, "Hardcoded password", "medium"),
        (3, "Eval usage", "critical"),
        (4, "SQL Injection", "high"),
    }


def test_scan_of_clean_code_has_no_findings(client):
    _add_default_rules(client)
    pid = _new_project(client)
    r = client.post(f"/projects/{pid}/scans", json={"code": "x = 1\ny = x + 2\n"})
    assert r.status_code == 201
    assert r.json()["findings"] == []
    assert r.json()["status"] == "completed"


def test_project_scans_are_listed_in_order(client):
    pid = _new_project(client)
    first = client.post(f"/projects/{pid}/scans", json={"code": "a = 1"}).json()["id"]
    second = client.post(f"/projects/{pid}/scans", json={"code": "b = 2"}).json()["id"]
    ids = [s["id"] for s in client.get(f"/projects/{pid}/scans").json()]
    assert ids == [first, second]


# ---------- Ошибочные сценарии (404, 409, 422) ----------
def test_duplicate_project_returns_409(client):
    _new_project(client, "dup")
    r = client.post("/projects/", json={"name": "dup"})
    assert r.status_code == 409


def test_duplicate_rule_returns_409(client):
    body = {"name": "same", "pattern": "abc"}
    assert client.post("/rules/", json=body).status_code == 201
    assert client.post("/rules/", json=body).status_code == 409


def test_invalid_regex_returns_422(client):
    r = client.post("/rules/", json={"name": "broken", "pattern": "([a-z"})
    assert r.status_code == 422


@pytest.mark.parametrize("method, url", [
    ("get", "/projects/999999"),
    ("get", "/projects/999999/scans"),
    ("get", "/scans/999999"),
    ("delete", "/rules/999999"),
])
def test_unknown_resource_returns_404(client, method, url):
    assert getattr(client, method)(url).status_code == 404


def test_project_without_name_returns_422(client):
    assert client.post("/projects/", json={"language": "python"}).status_code == 422


def test_scan_without_code_returns_422(client):
    pid = _new_project(client)
    assert client.post(f"/projects/{pid}/scans", json={}).status_code == 422


# ---------- Граничные случаи ----------
def test_scan_of_empty_code_returns_no_findings(client):
    pid = _new_project(client)
    r = client.post(f"/projects/{pid}/scans", json={"code": ""})
    assert r.status_code == 201
    assert r.json()["findings"] == []


def test_scan_of_500_lines_finds_every_match(client):
    client.post("/rules/", json={"name": "eval", "pattern": r"\beval\s*\(", "severity": "critical"})
    pid = _new_project(client)
    code = "\n".join("v = eval(x)" for _ in range(500))
    r = client.post(f"/projects/{pid}/scans", json={"code": code})
    assert r.status_code == 201
    assert len(r.json()["findings"]) == 500


def test_deleting_project_removes_its_scans(client):
    pid = _new_project(client)
    scan_id = client.post(f"/projects/{pid}/scans", json={"code": "x = 1"}).json()["id"]
    assert client.delete(f"/projects/{pid}").status_code == 204
    assert client.get(f"/scans/{scan_id}").status_code == 404


# ---------- Метрики и healthcheck ----------
def test_metrics_use_route_template_not_raw_url(client):
    pid = _new_project(client)
    client.get(f"/projects/{pid}")
    client.get(f"/projects/{pid}")
    text = client.get("/metrics").text
    assert 'path="/projects/{project_id}"' in text
    assert f'path="/projects/{pid}"' not in text
    assert metric_value(text, "http_requests_total",
                        {"method": "GET", "path": "/projects/{project_id}", "status": "200"}) >= 2


def test_metrics_count_scans_and_findings(client):
    _add_default_rules(client)
    pid = _new_project(client)
    before = client.get("/metrics").text
    client.post(f"/projects/{pid}/scans", json={"code": SAMPLE_CODE})
    after = client.get("/metrics").text
    assert metric_value(after, "sast_scans_executed_total") - metric_value(before, "sast_scans_executed_total") == 1
    for severity in ("medium", "critical", "high"):
        labels = {"severity": severity}
        assert (metric_value(after, "sast_findings_detected_total", labels)
                - metric_value(before, "sast_findings_detected_total", labels)) == 1


def test_rejected_rule_is_counted(client):
    before = client.get("/metrics").text
    client.post("/rules/", json={"name": "bad", "pattern": "(("})
    after = client.get("/metrics").text
    assert metric_value(after, "sast_rules_rejected_total") - metric_value(before, "sast_rules_rejected_total") == 1


def test_gauges_reflect_database_state(client):
    _add_default_rules(client)
    _new_project(client, "p1")
    _new_project(client, "p2")
    text = client.get("/metrics").text
    assert metric_value(text, "sast_projects_total") == 2
    assert metric_value(text, "sast_rules_total") == len(DEFAULT_RULES)


def test_metrics_route_is_not_counted_in_itself(client):
    client.get("/metrics")
    assert 'path="/metrics"' not in client.get("/metrics").text


def test_health_returns_503_when_db_is_down(client):
    from app.database import get_db
    from app.main import app

    class BrokenSession:
        def execute(self, *args, **kwargs):
            raise RuntimeError("database is down")

        def close(self):
            pass

    app.dependency_overrides[get_db] = lambda: BrokenSession()
    r = client.get("/health")
    assert r.status_code == 503
    assert r.json() == {"status": "error", "db": "unavailable"}
