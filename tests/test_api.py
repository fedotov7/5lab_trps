import os
import uuid

os.environ["DATABASE_URL"] = "sqlite:///./test.db"

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)


def uid() -> str:
    return uuid.uuid4().hex[:8]


def test_health():
    assert client.get("/health").json() == {"status": "ok", "db": "up"}


def test_project_crud():
    name = f"crud-{uid()}"
    r = client.post("/projects/", json={"name": name, "language": "python"})
    assert r.status_code == 201
    pid = r.json()["id"]
    assert client.get(f"/projects/{pid}").status_code == 200
    r = client.put(f"/projects/{pid}", json={"name": name, "language": "java"})
    assert r.json()["language"] == "java"
    assert client.delete(f"/projects/{pid}").status_code == 204
    assert client.get(f"/projects/{pid}").status_code == 404


def test_scan_finds_vulnerabilities():
    client.post("/rules/", json={"name": f"eval-{uid()}", "pattern": r"\beval\s*\(",
                                 "severity": "critical", "cwe": "CWE-95"})
    pid = client.post("/projects/", json={"name": f"scan-{uid()}"}).json()["id"]
    code = "x = 1\nresult = eval(user_input)\n"
    r = client.post(f"/projects/{pid}/scans", json={"code": code})
    assert r.status_code == 201
    findings = r.json()["findings"]
    assert any(f["line"] == 2 for f in findings)
    scan_id = r.json()["id"]
    assert client.get(f"/scans/{scan_id}").status_code == 200
    scans = client.get(f"/projects/{pid}/scans").json()
    assert len(scans) == 1 and scans[0]["id"] == scan_id
    assert client.get("/projects/999999/scans").status_code == 404
