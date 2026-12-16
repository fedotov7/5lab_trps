import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app import models
from app.database import Base, get_db
from app.main import DEFAULT_RULES, app
from tests.conftest import metric_value

SAMPLE_CODE = (
    "import os\n"
    'password = "admin123"\n'
    "result = eval(user_input)\n"
    'cursor.execute("SELECT * FROM users WHERE id=" + uid)\n'
)


@pytest.fixture(scope="module")
def postgres_url():
    """Поднимает временный контейнер PostgreSQL 15; без Docker тесты пропускаются."""
    tc_postgres = pytest.importorskip("testcontainers.postgres")
    try:
        container = tc_postgres.PostgresContainer("postgres:15")
        container.start()
    except Exception as exc:
        pytest.skip(f"Docker недоступен для testcontainers: {exc}")
    try:
        yield container.get_connection_url()
    finally:
        container.stop()


@pytest.fixture()
def pg(postgres_url):
    """Чистая схема в PostgreSQL + TestClient, подключённый к этой базе."""
    engine = create_engine(postgres_url)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        yield TestClient(app), engine, session_factory
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def _add_default_rules(client):
    for name, pattern, severity, cwe, description in DEFAULT_RULES:
        r = client.post("/rules/", json={"name": name, "pattern": pattern, "severity": severity,
                                         "cwe": cwe, "description": description})
        assert r.status_code == 201


def test_postgres_connection_and_health(pg):
    client, engine, _ = pg
    with engine.connect() as conn:
        assert conn.execute(text("SELECT 1")).scalar_one() == 1
        assert "PostgreSQL 15" in conn.execute(text("SELECT version()")).scalar_one()
    assert client.get("/health").json() == {"status": "ok", "db": "up"}


def test_postgres_scan_cycle_constraints_and_cascade(pg):
    client, engine, session_factory = pg
    _add_default_rules(client)

    pid = client.post("/projects/", json={"name": "demo", "language": "python"}).json()["id"]
    assert client.post("/projects/", json={"name": "demo"}).status_code == 409

    # ограничение UNIQUE на уровне самой БД (в обход проверки в API)
    with session_factory() as db:
        db.add(models.Project(name="demo"))
        with pytest.raises(IntegrityError):
            db.commit()

    scan = client.post(f"/projects/{pid}/scans", json={"code": SAMPLE_CODE})
    assert scan.status_code == 201
    assert sorted(f["line"] for f in scan.json()["findings"]) == [2, 3, 4]
    assert client.get(f"/scans/{scan.json()['id']}").status_code == 200

    # каскадное удаление: вместе с проектом исчезают сканирования и находки
    assert client.delete(f"/projects/{pid}").status_code == 204
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM scans")).scalar_one() == 0
        assert conn.execute(text("SELECT count(*) FROM findings")).scalar_one() == 0


def test_postgres_rule_validation_and_metrics(pg):
    client, _, _ = pg
    assert client.post("/rules/", json={"name": "bad", "pattern": "(("}).status_code == 422
    _add_default_rules(client)
    assert client.post("/rules/", json={"name": "Eval usage", "pattern": "x"}).status_code == 409

    pid = client.post("/projects/", json={"name": "metrics-demo"}).json()["id"]
    client.post(f"/projects/{pid}/scans", json={"code": SAMPLE_CODE})

    text_metrics = client.get("/metrics").text
    assert metric_value(text_metrics, "sast_projects_total") == 1
    assert metric_value(text_metrics, "sast_rules_total") == len(DEFAULT_RULES)
    assert metric_value(text_metrics, "sast_scans_total") == 1
    assert metric_value(text_metrics, "sast_findings_total") == 3
    assert metric_value(text_metrics, "sast_rules_rejected_total") >= 1
